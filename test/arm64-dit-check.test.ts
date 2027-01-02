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
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import type { FlowState } from "../src/verify/domain.ts";
import { verifyLeafWithStates } from "../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE } from "../src/verify/isa-arm64.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import type { CertifiedJumpTable } from "../src/verify/jump-tables.ts";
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

test("arm64-dit-check admits PAC pairing, FrameState-verified x30 restores, verifiedCallees, certifiedJumpTables, and NZCV-only msr, while failing closed on unsound inputs", () => {
  // 1. Positive PAC pairing: paciasp/autiasp/ret, paciasp/retaa, pacibsp/retab
  const pacAutRet = checkBytesArm64DitPreserved([
    0x3f, 0x23, 0x03, 0xd5, // paciasp
    0x00, 0x00, 0x01, 0xca, // eor x0, x0, x1
    0xbf, 0x23, 0x03, 0xd5, // autiasp
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ]);
  assert.equal(pacAutRet.ok, true, pacAutRet.ok ? "" : pacAutRet.message);

  const pacRetaa = checkBytesArm64DitPreserved([
    0x3f, 0x23, 0x03, 0xd5, // paciasp
    0x00, 0x00, 0x01, 0xca, // eor x0, x0, x1
    0xff, 0x0b, 0x5f, 0xd6, // retaa
  ]);
  assert.equal(pacRetaa.ok, true, pacRetaa.ok ? "" : pacRetaa.message);

  const pacRetab = checkBytesArm64DitPreserved([
    0x7f, 0x23, 0x03, 0xd5, // pacibsp
    0x00, 0x00, 0x01, 0xca, // eor x0, x0, x1
    0xff, 0x0f, 0x5f, 0xd6, // retab
  ]);
  assert.equal(pacRetab.ok, true, pacRetab.ok ? "" : pacRetab.message);

  // Negative PAC: missing autiasp, key mismatch (paciasp + retab), xpaclri strip, join conflict, signed tail call
  const pacNoAut = checkBytesArm64DitPreserved([
    0x3f, 0x23, 0x03, 0xd5, 0x00, 0x00, 0x01, 0xca, 0xc0, 0x03, 0x5f, 0xd6,
  ]);
  assert.equal(pacNoAut.ok, false);
  if (!pacNoAut.ok) assert.equal(pacNoAut.code, "dit-unclosed-cfg");

  const pacKeyMismatch = checkBytesArm64DitPreserved([
    0x3f, 0x23, 0x03, 0xd5, 0x00, 0x00, 0x01, 0xca, 0xff, 0x0f, 0x5f, 0xd6,
  ]);
  assert.equal(pacKeyMismatch.ok, false);
  if (!pacKeyMismatch.ok) assert.equal(pacKeyMismatch.code, "dit-unclosed-cfg");

  const pacStrip = checkBytesArm64DitPreserved([
    0x3f, 0x23, 0x03, 0xd5, 0xff, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6,
  ]);
  assert.equal(pacStrip.ok, false);
  if (!pacStrip.ok) assert.equal(pacStrip.code, "dit-unclosed-cfg");

  const pacJoinBad = checkBytesArm64DitPreserved([
    0x40, 0x00, 0x00, 0xb4, // cbz x0, +8
    0x3f, 0x23, 0x03, 0xd5, // paciasp
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ]);
  assert.equal(pacJoinBad.ok, false);
  if (!pacJoinBad.ok) assert.equal(pacJoinBad.code, "dit-unclosed-cfg");

  const pacSignedTail = checkBytesArm64DitPreserved(
    [0x3f, 0x23, 0x03, 0xd5, 0x10, 0x00, 0x00, 0x14], // paciasp; b +0x40 -> 0x44
    { verifiedCallees: new Set([0x44]) },
  );
  assert.equal(pacSignedTail.ok, false);
  if (!pacSignedTail.ok) assert.equal(pacSignedTail.code, "dit-unclosed-cfg");

  // 2. FrameState-verified x30 save/restore (`stp x29, x30` ... `ldp x29, x30`)
  const stpLdpBytes = [
    0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
    0x00, 0x00, 0x01, 0xca, // eor x0, x0, x1
    0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  // Negative without FlowStates: unverified ldp x30 fails closed.
  const noFlow = checkBytesArm64DitPreserved(stpLdpBytes);
  assert.equal(noFlow.ok, false);
  if (!noFlow.ok) assert.equal(noFlow.code, "dit-unclosed-cfg");

  // Positive with real verifyLeafWithStates FlowStates: FrameState proves x30 restored from exact saved slot.
  const vr = verifyLeafWithStates(stpLdpBytes, FUNC_ARM64_V2_PROFILE);
  assert.equal(vr.ok, true, vr.ok ? "" : vr.result.message);
  if (vr.ok) {
    const withFlow = checkDecodedArm64DitPreserved(vr.insns, { flowStates: vr.states });
    assert.equal(withFlow.ok, true, withFlow.ok ? "" : withFlow.message);

    // Negative: mismatched flowStates length fails closed.
    const badFlowLen = checkDecodedArm64DitPreserved(vr.insns, { flowStates: vr.states.slice(0, 1) });
    assert.equal(badFlowLen.ok, false);
    if (!badFlowLen.ok) assert.equal(badFlowLen.code, "dit-unclosed-cfg");

    // Negative: corrupted x30 stack slot before ldp fails closed even with FlowStates.
    const corruptDec = decodeArm64Leaf([
      0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
      0xe0, 0x07, 0x00, 0xf9, // str x0, [sp, #8] (clobbers saved x30!)
      0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ]);
    assert.equal(corruptDec.ok, true);
    if (corruptDec.ok) {
      // Simulate FlowState where slot depth 8 was overwritten with topVal.
      const corruptedStates = vr.states.map((st, idx) => {
        if (idx !== 2) return st;
        const slotsCopy = new Map(st.frame.slots);
        slotsCopy.delete(8);
        return { ...st, frame: { ...st.frame, slots: slotsCopy } };
      });
      const corruptRes = checkDecodedArm64DitPreserved(corruptDec.insns, { flowStates: corruptedStates });
      assert.equal(corruptRes.ok, false);
      if (!corruptRes.ok) assert.equal(corruptRes.code, "dit-unclosed-cfg");
    }

    // Negative: swapped restore (`ldp x30, x29, [sp], #16` loads saved x29 into x30!).
    const swapDec = decodeArm64Leaf([
      0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
      0xfe, 0x77, 0xc1, 0xa8, // ldp x30, x29, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ]);
    assert.equal(swapDec.ok, true);
    if (swapDec.ok) {
      const swapRes = checkDecodedArm64DitPreserved(swapDec.insns, {
        flowStates: [vr.states[0]!, vr.states[2]!, vr.states[3]!],
      });
      assert.equal(swapRes.ok, false);
      if (!swapRes.ok) assert.equal(swapRes.code, "dit-unclosed-cfg");
    }
  }

  // Positive: PAC + FrameState-verified stp/ldp x29, x30 via verifyLeafWithStates.
  const pacFrameBytes = [
    0x3f, 0x23, 0x03, 0xd5, // paciasp
    0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
    0x00, 0x00, 0x01, 0xca, // eor x0, x0, x1
    0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
    0xbf, 0x23, 0x03, 0xd5, // autiasp
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const vrPac = verifyLeafWithStates(pacFrameBytes, FUNC_ARM64_V2_PROFILE);
  assert.equal(vrPac.ok, true, vrPac.ok ? "" : vrPac.result.message);
  if (vrPac.ok) {
    const pacFrameOk = checkDecodedArm64DitPreserved(vrPac.insns, { flowStates: vrPac.states });
    assert.equal(pacFrameOk.ok, true, pacFrameOk.ok ? "" : pacFrameOk.message);
  }

  // 3. verifiedCallees: direct tail `b` and `bl` admitted when target is in set; jcc & unlisted targets refused
  const tailOk = checkBytesArm64DitPreserved([0x10, 0x00, 0x00, 0x14], {
    verifiedCallees: new Set([0x40]),
  });
  assert.equal(tailOk.ok, true, tailOk.ok ? "" : tailOk.message);

  const callOk = checkBytesArm64DitPreserved(
    [0x10, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6], // bl +0x40; ret
    { verifiedCallees: new Set([0x40]) },
  );
  assert.equal(callOk.ok, true, callOk.ok ? "" : callOk.message);

  const callUnlisted = checkBytesArm64DitPreserved(
    [0x10, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6],
    { verifiedCallees: new Set([0x80]) },
  );
  assert.equal(callUnlisted.ok, false);
  if (!callUnlisted.ok) assert.equal(callUnlisted.code, "dit-unclosed-cfg");

  // External conditional branch (`b.eq +0x40; ret`) MUST NOT be admitted even via verifiedCallees.
  const extJcc = checkBytesArm64DitPreserved(
    [0x00, 0x02, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6],
    { verifiedCallees: new Set([0x40]) },
  );
  assert.equal(extJcc.ok, false);
  if (!extJcc.ok) assert.equal(extJcc.code, "dit-unclosed-cfg");

  // PAC + bl without FlowStates MUST fail closed (bl clobbers signed x30).
  const pacCallNoFlow = checkBytesArm64DitPreserved(
    [
      0x3f, 0x23, 0x03, 0xd5, // paciasp
      0x10, 0x00, 0x00, 0x94, // bl +0x40 -> 0x44
      0xbf, 0x23, 0x03, 0xd5, // autiasp
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    { verifiedCallees: new Set([0x44]) },
  );
  assert.equal(pacCallNoFlow.ok, false);
  if (!pacCallNoFlow.ok) assert.equal(pacCallNoFlow.code, "dit-unclosed-cfg");

  // 4. Certified jump tables (`br x0`)
  const jtBytes = [
    0x00, 0x00, 0x1f, 0xd6, // 0x00: br x0
    0x20, 0x00, 0x80, 0xd2, // 0x04: mov x0, #1
    0xc0, 0x03, 0x5f, 0xd6, // 0x08: ret
    0x40, 0x00, 0x80, 0xd2, // 0x0c: mov x0, #2
    0xc0, 0x03, 0x5f, 0xd6, // 0x10: ret
  ];
  const validJt: CertifiedJumpTable = {
    leaIndex: 0,
    baseDefIndex: 0,
    loadIndex: 0,
    loadOffset: 0,
    addIndex: null,
    jmpIndex: 0,
    jmpOffset: 0,
    indexReg: "x0",
    baseReg: "x1",
    tableBaseReg: "x1",
    baseLeaIndex: null,
    offShift: 0,
    maxIndex: 1,
    tableVa: 0x2000,
    tableBaseVa: 0x2000,
    roRegionIndex: 0,
    tableBaseOffset: 0,
    entryCount: 2,
    entrySize: 4,
    encoding: "rel32s",
    targetOffsets: [4, 12],
    targetIndices: [1, 3],
  };
  const jtOk = checkBytesArm64DitPreserved(jtBytes, { certifiedJumpTables: [validJt] });
  assert.equal(jtOk.ok, true, jtOk.ok ? "" : jtOk.message);

  // Negative: uncertified br x0 fails closed.
  assert.equal(checkBytesArm64DitPreserved(jtBytes).ok, false);

  // Negative: certified jump table with out-of-slice target or empty targets fails closed.
  const jtOob = checkBytesArm64DitPreserved(jtBytes, {
    certifiedJumpTables: [{ ...validJt, targetOffsets: [4, 0x100], targetIndices: [1, 99] }],
  });
  assert.equal(jtOob.ok, false);
  if (!jtOob.ok) assert.equal(jtOob.code, "dit-unclosed-cfg");

  const jtEmpty = checkBytesArm64DitPreserved(jtBytes, {
    certifiedJumpTables: [{ ...validJt, entryCount: 0, targetOffsets: [], targetIndices: [] }],
  });
  assert.equal(jtEmpty.ok, false);
  if (!jtEmpty.ok) assert.equal(jtEmpty.code, "dit-unclosed-cfg");

  // Negative: PAC + certified jump table where one arm forgets autiasp fails closed.
  const pacJtBadBytes = [
    0x3f, 0x23, 0x03, 0xd5, // 0x00: paciasp
    0x00, 0x00, 0x1f, 0xd6, // 0x04: br x0
    0xbf, 0x23, 0x03, 0xd5, // 0x08: autiasp
    0xc0, 0x03, 0x5f, 0xd6, // 0x0c: ret
    0xc0, 0x03, 0x5f, 0xd6, // 0x10: ret (MISSING autiasp!)
  ];
  const pacJtBad = checkBytesArm64DitPreserved(pacJtBadBytes, {
    certifiedJumpTables: [
      { ...validJt, jmpIndex: 1, jmpOffset: 4, targetOffsets: [8, 16], targetIndices: [2, 4] },
    ],
  });
  assert.equal(pacJtBad.ok, false);
  if (!pacJtBad.ok) assert.equal(pacJtBad.code, "dit-unclosed-cfg");

  // 5. Closed EL0 MSR allowlist: NZCV only (0xd51b4200..0xd51b421f / sysreg 0x5a10)
  const mkMsr = (bytesHex: string, immediate: number | null, writesRegs: string[]): DecodedInsn =>
    ({
      offset: 0,
      length: 4,
      bytesHex,
      opClass: "sysreg",
      opName: "msr",
      dstReg: null,
      srcReg: "x0",
      opWidth: 64,
      immediate,
      immediateU32: immediate,
      readsRegs: ["x0"],
      writesRegs,
      memAccess: [],
      branchKind: null,
      branchTarget: null,
      flagEffect: "clobber",
      readsFlags: false,
    }) as unknown as DecodedInsn;
  const retStub = {
    offset: 4,
    length: 4,
    bytesHex: "c0 03 5f d6",
    opClass: "ret",
    opName: "ret",
    dstReg: null,
    srcReg: "x30",
    opWidth: 64,
    immediate: null,
    immediateU32: null,
    readsRegs: ["x30"],
    writesRegs: [],
    memAccess: [],
    branchKind: "ret",
    branchTarget: null,
    flagEffect: "none",
    readsFlags: false,
  } as unknown as DecodedInsn;

  const nzcvOk = checkDecodedArm64DitPreserved([mkMsr("00 42 1b d5", 0x5a10, ["nzcv"]), retStub]);
  assert.equal(nzcvOk.ok, true, nzcvOk.ok ? "" : nzcvOk.message);

  // Raw bytes `msr nzcv, x0; ret` pass raw PSTATE/DIT scan (only rejected at decode stage, NOT dit-state-write).
  const rawNzcv = checkBytesArm64DitPreserved([0x00, 0x42, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rawNzcv.ok, false);
  if (!rawNzcv.ok) assert.equal(rawNzcv.code, "dit-decode-failed");

  // Negative MSR: forged bytesHex (`msr dit, x0` = a0 42 1b d5), FPCR, FPSR, unknown sysreg, empty writesRegs
  for (const bad of [
    mkMsr("a0 42 1b d5", 0x5a10, ["nzcv"]), // raw word is DIT even if fields claim NZCV!
    mkMsr("00 44 1b d5", 0x5a20, ["fpcr"]), // FPCR
    mkMsr("20 44 1b d5", 0x5a21, ["fpsr"]), // FPSR
    mkMsr("00 00 00 00", 0x5e82, []),       // unknown EL0 sysreg (TPIDR_EL0)
    mkMsr("00 00 00 00", null, ["pstate"]), // PSTATE
    mkMsr("00 00 00 00", null, []),         // unattested msr
  ]) {
    const r = checkDecodedArm64DitPreserved([bad, retStub]);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "dit-state-write");
  }
});
