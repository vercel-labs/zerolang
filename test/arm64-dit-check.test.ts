import assert from "node:assert/strict";
import { test } from "node:test";

import type { DecodedInsn } from "../src/arch/insn.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { verifySideChannelArm64 } from "../src/experimental/prove/side-channel/taint-arm64.ts";
import type { RoutineSpec } from "../src/experimental/prove/types.ts";
import {
  checkBytesArm64DitPreserved,
  checkDecodedArm64DitPreserved,
} from "../src/verify/arm64-dit-check.ts";
import type { FlowState } from "../src/verify/domain.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { runCli } from "./harness.ts";

test("checkBytesArm64DitPreserved admits closed AArch64 CT routines and rejects raw msr dit writes and unclosed CFG", () => {
  // Positive: `eor x0, x0, x1; ret` (`00 00 01 ca c0 03 5f d6`)
  const ok = checkBytesArm64DitPreserved([0x00, 0x00, 0x01, 0xca, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
  if (ok.ok) {
    assert.equal(ok.routinePreservesDit, true);
    assert.equal(ok.checkedInsns, 2);
  }

  // Negative 1: raw `msr dit, #0; ret` (`5f 40 03 d5 c0 03 5f d6`) MUST fail closed.
  const msrImm0 = checkBytesArm64DitPreserved([0x5f, 0x40, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(msrImm0.ok, false);
  if (!msrImm0.ok) assert.equal(msrImm0.code, "dit-state-write");

  // Negative 2: raw `msr dit, x0; ret` (`a0 42 1b d5 c0 03 5f d6`) MUST fail closed.
  const msrReg = checkBytesArm64DitPreserved([0xa0, 0x42, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(msrReg.ok, false);
  if (!msrReg.ok) assert.equal(msrReg.code, "dit-state-write");

  // Negative 3: non-LR return `ret x0` (`00 00 5f d6`) MUST fail closed.
  const retX0 = checkBytesArm64DitPreserved([0x00, 0x00, 0x5f, 0xd6]);
  assert.equal(retX0.ok, false);
  if (!retX0.ok) assert.equal(retX0.code, "dit-unclosed-cfg");

  // Negative 4: external branch `b +0x40` (`10 00 00 14`) MUST fail closed.
  const extBranch = checkBytesArm64DitPreserved([0x10, 0x00, 0x00, 0x14]);
  assert.equal(extBranch.ok, false);
  if (!extBranch.ok) assert.equal(extBranch.code, "dit-unclosed-cfg");

  // Negative 5: fallthrough without `ret` (`00 00 01 ca`) MUST fail closed.
  const fall = checkBytesArm64DitPreserved([0x00, 0x00, 0x01, 0xca]);
  assert.equal(fall.ok, false);
  if (!fall.ok) assert.equal(fall.code, "dit-unclosed-cfg");

  // Negative 6: unaligned byte stream MUST fail closed.
  const unaligned = checkBytesArm64DitPreserved([0xc0, 0x03, 0x5f]);
  assert.equal(unaligned.ok, false);
  if (!unaligned.ok) assert.equal(unaligned.code, "dit-invalid-length");
});

test("checkDecodedArm64DitPreserved rejects decoded msr ops and explicit DIT register writes", () => {
  const mkStub = (opName: string, writesRegs: string[], opClass: string = "alu"): DecodedInsn =>
    ({
      offset: 0,
      length: 4,
      bytesHex: "00000000",
      opClass,
      opName,
      dstReg: null,
      srcReg: null,
      opWidth: 64,
      immediate: null,
      readsRegs: [],
      writesRegs,
      memAccess: [],
      branchKind: opClass === "ret" ? "ret" : null,
      branchTarget: null,
      flagEffect: "none",
      readsFlags: false,
    }) as unknown as DecodedInsn;

  const rMsr = checkDecodedArm64DitPreserved([mkStub("msr", []), mkStub("ret", [], "ret")]);
  assert.equal(rMsr.ok, false);
  if (!rMsr.ok) assert.equal(rMsr.code, "dit-state-write");

  const rReg = checkDecodedArm64DitPreserved([mkStub("custom", ["DIT"]), mkStub("ret", [], "ret")]);
  assert.equal(rReg.ok, false);
  if (!rReg.ok) assert.equal(rReg.code, "dit-state-write");
});

test("checkDecodedArm64DitPreserved rejects fallthrough gaps, invalid offsets/lengths, and LR overwrites", () => {
  const mkInsn = (
    offset: number,
    opName: string,
    opts: {
      length?: number;
      opClass?: string;
      dstReg?: string | null;
      srcReg?: string | null;
      writesRegs?: string[];
      branchKind?: "jmp" | "jcc" | "call" | "ret" | null;
      branchTarget?: number | null;
    } = {},
  ): DecodedInsn =>
    ({
      offset,
      length: opts.length ?? 4,
      bytesHex: "00000000",
      opClass: opts.opClass ?? "alu",
      opName,
      dstReg: opts.dstReg ?? null,
      srcReg: opts.srcReg ?? null,
      opWidth: 64,
      immediate: null,
      readsRegs: [],
      writesRegs: opts.writesRegs ?? [],
      memAccess: [],
      branchKind: opts.branchKind ?? (opts.opClass === "ret" ? "ret" : null),
      branchTarget: opts.branchTarget ?? null,
      flagEffect: "none",
      readsFlags: false,
    }) as unknown as DecodedInsn;

  // Positive: contiguous fallthrough into ret passes.
  const contig = checkDecodedArm64DitPreserved([
    mkInsn(0, "eor", { dstReg: "x0", writesRegs: ["x0"] }),
    mkInsn(4, "ret", { opClass: "ret", srcReg: "x30" }),
  ]);
  assert.equal(contig.ok, true, contig.ok ? "" : contig.message);

  // Positive: unconditional branch jumping over gap to scanned ret has closed CFG.
  const jmpOver = checkDecodedArm64DitPreserved([
    mkInsn(0, "b", { opClass: "jmp", branchKind: "jmp", branchTarget: 8 }),
    mkInsn(8, "ret", { opClass: "ret", srcReg: "x30" }),
  ]);
  assert.equal(jmpOver.ok, true, jmpOver.ok ? "" : jmpOver.message);

  // Negative 1: gap [4, 8) after fallthrough instruction leaves executed code outside DIT scan.
  const gap = checkDecodedArm64DitPreserved([
    mkInsn(0, "eor", { dstReg: "x0", writesRegs: ["x0"] }),
    mkInsn(8, "ret", { opClass: "ret", srcReg: "x30" }),
  ]);
  assert.equal(gap.ok, false);
  if (!gap.ok) {
    assert.equal(gap.code, "dit-unclosed-cfg");
    assert.equal(gap.offset, 0);
  }

  // Negative 2: unsorted stream where a non-last instruction falls past end of slice.
  const unsortedFall = checkDecodedArm64DitPreserved([
    mkInsn(8, "eor", { dstReg: "x0", writesRegs: ["x0"] }),
    mkInsn(0, "ret", { opClass: "ret", srcReg: "x30" }),
  ]);
  assert.equal(unsortedFall.ok, false);
  if (!unsortedFall.ok) assert.equal(unsortedFall.code, "dit-unclosed-cfg");

  // Negative 3: forged instruction length != 4 hiding skipped bytes.
  const badLen = checkDecodedArm64DitPreserved([
    mkInsn(0, "eor", { length: 8, dstReg: "x0", writesRegs: ["x0"] }),
    mkInsn(8, "ret", { opClass: "ret", srcReg: "x30" }),
  ]);
  assert.equal(badLen.ok, false);
  if (!badLen.ok) assert.equal(badLen.code, "dit-unclosed-cfg");

  // Negative 4: duplicate instruction offsets.
  const dupOff = checkDecodedArm64DitPreserved([
    mkInsn(0, "eor", { dstReg: "x0", writesRegs: ["x0"] }),
    mkInsn(0, "ret", { opClass: "ret", srcReg: "x30" }),
  ]);
  assert.equal(dupOff.ok, false);
  if (!dupOff.ok) assert.equal(dupOff.code, "dit-unclosed-cfg");

  // Negative 5: raw `mov x30, x0; ret` (`fe 03 00 aa c0 03 5f d6`) hijacks LR return target.
  const lrHijack = checkBytesArm64DitPreserved([0xfe, 0x03, 0x00, 0xaa, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(lrHijack.ok, false);
  if (!lrHijack.ok) assert.equal(lrHijack.code, "dit-unclosed-cfg");

  // Negative 6: raw `adr x30, #0x40; ret` (`1e 02 00 10 c0 03 5f d6`) hijacks LR return target.
  const adrLr = checkBytesArm64DitPreserved([0x1e, 0x02, 0x00, 0x10, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(adrLr.ok, false);
  if (!adrLr.ok) assert.equal(adrLr.code, "dit-unclosed-cfg");

  // Negative 7: raw `eret` (`e0 03 9f d6`) and out-of-range byte value fail closed.
  const eretWord = checkBytesArm64DitPreserved([0xe0, 0x03, 0x9f, 0xd6]);
  assert.equal(eretWord.ok, false);
  if (!eretWord.ok) assert.equal(eretWord.code, "dit-state-write");

  const badByte = checkBytesArm64DitPreserved([0x00, 0x00, 0x01, 0x1ca]);
  assert.equal(badByte.ok, false);
  if (!badByte.ok) assert.equal(badByte.code, "dit-decode-failed");

  // Positive: closed local loop (`subs x0, x0, #1; b.ne -4; ret`).
  const loopOk = checkBytesArm64DitPreserved([
    0x00, 0x04, 0x00, 0xf1,
    0xe1, 0xff, 0xff, 0x54,
    0xc0, 0x03, 0x5f, 0xd6,
  ]);
  assert.equal(loopOk.ok, true, loopOk.ok ? "" : loopOk.message);
});

test("verifySideChannelArm64 enforces static PSTATE.DIT preservation fail-closed", () => {
  // 1. Positive: real arm64 constant-time routine passes side-channel proof with static DIT preservation.
  const cli = runCli([
    "prove", "--target", "linux-aarch64", "--dir", "catalog/crypto/ct_is_zero@0.0.0/arm64", "--mode", "side-channel", "--solver", "z3",
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const parsed = JSON.parse(cli.stdout) as { ok: boolean; verdict?: string };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.verdict, "SIDE_CHANNEL_PROVED");

  // 2. Negative: decoded AArch64 stream writing PSTATE.DIT (`msr`) fails closed with ct-dit-not-preserved.
  const mkStub = (offset: number, opName: string, opClass: string = "other"): DecodedInsn =>
    ({
      offset,
      length: 4,
      bytesHex: "1f4003d5",
      opName,
      opClass,
      dstReg: null,
      srcReg: opClass === "ret" ? "x30" : null,
      writesRegs: [],
      readsRegs: [],
      memAccess: [],
      immediate: null,
      branchKind: opClass === "ret" ? "ret" : null,
      branchTarget: null,
      flagEffect: "none",
      readsFlags: false,
    }) as unknown as DecodedInsn;

  const stubFlow = {} as unknown as FlowState;
  const stubSpec = {
    schema: "zerolang-spec-v1",
    params: [],
    stackBytes: 0,
    secrets: { inputs: ["x"], declassified: [], eraseMemory: [] },
  } as unknown as RoutineSpec;
  const stubContract = {
    abi: { params: [], returns: [], clobbers: [], preserves: [], stack_bytes: 0, stack_align: 16 },
    memory: { side_effect_class: "none", disjoint_pairs: [], writes_only_declared_params: true },
  } as unknown as RoutineContract;

  const res = verifySideChannelArm64(
    [mkStub(0, "msr"), mkStub(4, "ret", "ret")],
    [stubFlow, stubFlow],
    stubSpec,
    stubContract,
    null,
    LEAF_PROFILE,
  );
  assert.equal(res.ok, false, "msr write to PSTATE.DIT must fail closed in verifySideChannelArm64");
  if (!res.ok) {
    assert.equal(res.code, "ct-dit-not-preserved");
  }
});
