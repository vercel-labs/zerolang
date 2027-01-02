/**
 * The verifier's abstract state, read one instruction at a time: what `zero lsp` hover and
 * `zero observe` both show.
 *
 * A state exists only where the verifier reached a proof, so these tests pin the agreement
 * with `verifyLeaf` first, then the facts a state carries: the length bound, the proven
 * registers, the frame and its slots, and the last flag fact.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { resolveForeignAbiContext } from "../src/foreign/abi.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { emptyFrame, noWritten, sintVal, topVal, type FlowState, type RegVal } from "../src/verify/domain.ts";
import { leafFlow, flowLines, summarizeState } from "../src/verify/flow.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";
import type { AllowedRangeSyscalls } from "../src/verify/syscalls.ts";

/** A leaf that verifies: a countdown loop that counts newlines. */
const COUNTED = [
  "31 c0", "48 85 f6", "74 13", "31 d2", "80 3c 17 0a",
  "75 03", "48 ff c0", "48 ff c2", "48 39 f2", "72 ef", "c3",
].join(" ");

/**
 * A frame of 24 bytes that spills a pointer into it. The v1 leaf profile has no local
 * frame, so the profile that allows one is the one this routine is read under.
 */
const FRAMED = "53 48 83 ec 10 48 89 3c 24 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 5b c3";

function bytesOf(hex: string): number[] {
  const out: number[] = [];
  for (const part of hex.trim().split(/\s+/)) {
    if (part !== "") {
      out.push(parseInt(part, 16));
    }
  }
  return out;
}

test("a state is reported exactly where the verifier proves the span", () => {
  const accepted = [COUNTED, FRAMED, "31 c0 c3", "48 83 ec 08 48 83 c4 08 c3", "eb 01 90 c3"];
  for (const hex of accepted) {
    const verified = verifyLeaf(bytesOf(hex), SIMD_PROFILE);
    const flow = leafFlow(bytesOf(hex), SIMD_PROFILE);
    assert.equal(flow.ok, verified.ok, hex + ": " + verified.message);
  }

  const refused = ["", "0f 05", "eb 02 31 c0 c3", "e8 00 00 00 00 c3"];
  for (const hex of refused) {
    const verified = verifyLeaf(bytesOf(hex), SIMD_PROFILE);
    const flow = leafFlow(bytesOf(hex), SIMD_PROFILE);
    assert.equal(verified.ok, false);
    assert.equal(flow.ok, false);
    if (flow.ok === false) {
      assert.equal(flow.code, verified.code);
    }
  }
});

test("a state names the length bound and the registers the verifier proved", () => {
  const flow = leafFlow(bytesOf(COUNTED));
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const first = flow.steps[0];
  assert.equal(first?.offset, 0);
  assert.equal(first?.op, "xor");
  assert.deepEqual(first?.state.length, { region: "buf", lo: 0, hi: 4096 });
  assert.deepEqual(first?.state.registers, [
    {
      name: "rsi",
      value: { kind: "int", lo: 0, hi: 4096, max_minus_len: 0 },
    },
    {
      name: "rdi",
      value: { kind: "ptr", region: "buf", off_lo: 0, off_hi: 0, nullable: false, max_off_minus_len: null },
    },
  ]);
  assert.deepEqual(first?.state.saved, ["rbx", "rbp", "r12", "r13", "r14", "r15"]);
  assert.deepEqual(first?.state.frame, { rsp_offset: 0, frame_bytes: 0, pushes: 0, slots: [] });
  assert.equal(first?.state.flags, null);

  /* The guard on the loop raises the lower bound of the length and of the counter. */
  const guarded = flow.steps[3];
  assert.equal(guarded?.op, "xor");
  assert.deepEqual(guarded?.state.length, { region: "buf", lo: 1, hi: 4096 });
  const counter = guarded?.state.registers.find((register) => register.name === "rsi");
  assert.deepEqual(counter?.value, { kind: "int", lo: 1, hi: 4096, max_minus_len: 0 });
});

test("a state carries the frame, its slots, and the last comparison", () => {
  const flow = leafFlow(bytesOf(FRAMED), SIMD_PROFILE);
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const spilled = flow.steps[3];
  assert.equal(spilled?.op, "mov");
  assert.equal(spilled?.offset, 9);
  assert.deepEqual(spilled?.state.frame, {
    rsp_offset: 24,
    frame_bytes: 24,
    pushes: 1,
    slots: [
      { depth: 8, value: "saved rbx" },
      { depth: 24, value: "spill ptr buf[0..0]" },
    ],
  });

  const compared = flow.steps[5];
  assert.equal(compared?.op, "jcc");
  assert.equal(compared?.offset, 16);
  assert.equal(compared?.state.flags, "test rsi,rsi");

  const lines = flowLines(spilled?.state ?? summarizeState(flow.steps[0]?.state as never));
  assert.deepEqual(lines, [
    "len buf 0..4096",
    "rsi 0..4096",
    "rdi ptr buf[0..0]",
    "callee-saved rbx rbp r12 r13 r14 r15 unchanged",
    "rsp entry-24, frame 24 bytes, 1 push",
    "slot 8: saved rbx",
    "slot 24: spill ptr buf[0..0]",
  ]);
});

test("the state lines lead with the length bound and name only regions the state holds", () => {
  const flow = leafFlow(bytesOf(COUNTED));
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const lines = flowLines(flow.steps[0]?.state as never);
  assert.equal(lines[0], "len buf 0..4096");
  assert.equal(lines.includes("rdi ptr buf[0..0]"), true);
  assert.equal(lines.some((line) => line.startsWith("region ")), false);
});

test("the flag fact names the register at the width the comparison read", () => {
  // A byte-sized compare sets SF from the low byte, so the reader must see `al` and not
  // `rax`: the two describe different conditions. The words are authored here.
  const cases = [
    { hex: "3c 00 c3", flags: "cmp al,0" },
    { hex: "83 f8 00 c3", flags: "cmp eax,0" },
    { hex: "84 c0 c3", flags: "test al,al" },
  ];
  for (const one of cases) {
    const flow = leafFlow(bytesOf(one.hex));
    if (flow.ok === false) {
      throw new Error(one.hex + ": " + flow.code + " " + flow.message);
    }
    const last = flow.steps[flow.steps.length - 1];
    assert.equal(last?.state.flags, one.flags, one.hex);
  }
});

test("a copy of a saved register is not reported as an unchanged register", () => {
  /* mov rax, rbp ; ret. rax holds a copy of the caller's rbp, so rax itself did not
     arrive with a value of its own. */
  const flow = leafFlow(bytesOf("48 89 e8 c3"));
  if (flow.ok === false) {
    throw new Error(flow.code + ": " + flow.message);
  }
  const last = flow.steps[flow.steps.length - 1];
  assert.deepEqual(last?.state.saved, ["rbx", "rbp", "r12", "r13", "r14", "r15"]);
  assert.equal(last?.state.saved.indexOf("rax"), -1);
});

test("a span the two decoders disagree on has no state to report", () => {
  // `verifyLeaf` proves a span only when both decoders agree, so a disagreement is a
  // refusal here too: a state read from one decoder's view of bytes the other rejects
  // would be a proof for a span the verifier never accepted.
  const hex = "d2 e5 c3";
  const verified = verifyLeaf(bytesOf(hex));
  assert.equal(verified.ok, false, hex);
  assert.equal(verified.ok === false ? verified.code : "", "decoder-disagreement", hex);
  const flow = leafFlow(bytesOf(hex));
  assert.equal(flow.ok, false, hex);
  if (flow.ok === false && verified.ok === false) {
    assert.equal(flow.code, verified.code, hex);
  }
});

test("a leaf the verifier refuses for an unsafe access has no state to report", () => {
  // The per-instruction checks are part of the proof, so a leaf they reject has no state,
  // even though the abstract interpretation over it succeeded.
  for (const hex of ["88 07 c3", "8a 04 37 c3", "48 8b 87 00 10 00 00 c3"]) {
    const verified = verifyLeaf(bytesOf(hex));
    assert.equal(verified.ok, false, hex);
    const flow = leafFlow(bytesOf(hex));
    assert.equal(flow.ok, false, hex);
    if (flow.ok === false && verified.ok === false) {
      assert.equal(flow.code, verified.code, hex);
    }
  }
});

test("negative sint(32) registers report zero-extended full-width values while sint(64) stays signed", () => {
  // End-to-end x86-64: `mov eax, -1 ; ret` zero-extends into rax = 0xffffffff (4294967295).
  const flow32 = leafFlow(bytesOf("b8 ff ff ff ff c3"));
  assert.equal(flow32.ok, true);
  if (flow32.ok) {
    const retStep = flow32.steps[flow32.steps.length - 1]!;
    const rax = retStep.state.registers.find((r) => r.name === "rax");
    assert.deepEqual(rax?.value, { kind: "int", lo: 4294967295, hi: 4294967295, max_minus_len: null });
    assert.ok(flowLines(retStep.state).includes("rax 4294967295"));
  }

  // End-to-end x86-64: `mov rax, -1 ; ret` sign-extends to full 64-bit -1.
  const flow64 = leafFlow(bytesOf("48 c7 c0 ff ff ff ff c3"));
  assert.equal(flow64.ok, true);
  if (flow64.ok) {
    const retStep = flow64.steps[flow64.steps.length - 1]!;
    const rax = retStep.state.registers.find((r) => r.name === "rax");
    assert.deepEqual(rax?.value, { kind: "int", lo: -1, hi: -1, max_minus_len: null });
    assert.ok(flowLines(retStep.state).includes("rax -1"));
  }

  // Direct summarizeState checks for strictly-negative sint(32), zero-straddling sint(32), and sint(64).
  const regs: RegVal[] = [];
  for (let i = 0; i < 16; i++) regs.push(topVal());
  regs[0] = sintVal(32, -5, -1);     // rax: [2^32 - 5, 2^32 - 1]
  regs[1] = sintVal(32, -5, 5);      // rcx: straddles 0 -> [0, 2^32 - 1]
  regs[2] = sintVal(64, -10, -2);    // rdx: full 64-bit [-10, -2]
  const st: FlowState = {
    regs,
    written: noWritten(16),
    frame: emptyFrame(),
    flags: null,
    lengthRegion: "buf",
    lenLo: 0,
    lenHi: 4096,
    regions: [],
  };
  const summary = summarizeState(st);
  assert.deepEqual(
    summary.registers.find((r) => r.name === "rax")?.value,
    { kind: "int", lo: 4294967291, hi: 4294967295, max_minus_len: null },
  );
  assert.deepEqual(
    summary.registers.find((r) => r.name === "rcx")?.value,
    { kind: "int", lo: 0, hi: 4294967295, max_minus_len: null },
  );
  assert.deepEqual(
    summary.registers.find((r) => r.name === "rdx")?.value,
    { kind: "int", lo: -10, hi: -2, max_minus_len: null },
  );
  const lines = flowLines(summary);
  assert.ok(lines.includes("rax 4294967291..4294967295"));
  assert.ok(lines.includes("rcx 0..4294967295"));
  assert.ok(lines.includes("rdx -10..-2"));
});

test("leafFlow threads jumpTableCtx for x86-64 RIP-relative and AArch64 adr rodata and fails closed without it or on OOB/x18", () => {
  // x86-64: `mov eax, dword ptr [rip + 0x100]; ret` (codeVa = 0x1000 -> reads [0x1106, 0x110a))
  const x64RoBytes = bytesOf("8b 05 00 01 00 00 c3");
  const x64JtOk: JumpTableContext = {
    codeVa: 0x1000,
    roRegions: [{ va: 0x1100, bytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] }],
    isPie: true,
  };
  const x64VerOk = verifyLeaf(x64RoBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, x64JtOk);
  const x64FlowOk = leafFlow(x64RoBytes, FUNC_V2_PROFILE, null, null, x64JtOk);
  assert.equal(x64VerOk.ok, true, x64VerOk.message);
  assert.equal(x64FlowOk.ok, true);
  if (x64FlowOk.ok) {
    assert.equal(x64FlowOk.steps.length, 2);
    assert.equal(x64FlowOk.steps[0]?.op, "mov");
    assert.equal(x64FlowOk.steps[1]?.op, "ret");
  }

  // Negative: without jumpTableCtx, x86-64 RIP-relative load fails closed and agrees with verifyLeaf.
  const x64VerNoJt = verifyLeaf(x64RoBytes, FUNC_V2_PROFILE);
  const x64FlowNoJt = leafFlow(x64RoBytes, FUNC_V2_PROFILE);
  assert.equal(x64VerNoJt.ok, false);
  assert.equal(x64FlowNoJt.ok, false);
  if (!x64FlowNoJt.ok) {
    assert.equal(x64FlowNoJt.code, x64VerNoJt.code);
  }

  // Negative: shrunk RO region causes OOB load and fails closed.
  const x64JtOob: JumpTableContext = {
    codeVa: 0x1000,
    roRegions: [{ va: 0x1100, bytes: [1, 2, 3, 4, 5, 6, 7, 8] }],
    isPie: true,
  };
  const x64VerOob = verifyLeaf(x64RoBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, x64JtOob);
  const x64FlowOob = leafFlow(x64RoBytes, FUNC_V2_PROFILE, null, null, x64JtOob);
  assert.equal(x64VerOob.ok, false);
  assert.equal(x64FlowOob.ok, false);
  if (!x64FlowOob.ok) {
    assert.equal(x64FlowOob.code, x64VerOob.code);
  }

  // AArch64: `adr x2, #0x100; ldr w0, [x2]; ret` (codeVa = 0x1000 -> x2 = 0x1100)
  const arm64RoBytes = bytesOf("02 08 00 10 40 00 40 b9 c0 03 5f d6");
  const arm64JtOk: JumpTableContext = {
    codeVa: 0x1000,
    roRegions: [{ va: 0x1100, bytes: [1, 2, 3, 4, 5, 6, 7, 8] }],
    isPie: true,
  };
  const arm64VerOk = verifyLeaf(arm64RoBytes, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, arm64JtOk);
  const arm64FlowOk = leafFlow(arm64RoBytes, LEAF_ARM64_PROFILE, null, null, arm64JtOk);
  assert.equal(arm64VerOk.ok, true, arm64VerOk.message);
  assert.equal(arm64FlowOk.ok, true);
  if (arm64FlowOk.ok) {
    assert.equal(arm64FlowOk.steps.length, 3);
    const x2BeforeLoad = arm64FlowOk.steps[1]?.state.registers.find((r) => r.name === "x2");
    assert.equal(x2BeforeLoad?.value.kind, "ptr");
  }

  // Negative: without jumpTableCtx, AArch64 `adr` fails closed.
  const arm64VerNoJt = verifyLeaf(arm64RoBytes, LEAF_ARM64_PROFILE);
  const arm64FlowNoJt = leafFlow(arm64RoBytes, LEAF_ARM64_PROFILE);
  assert.equal(arm64VerNoJt.ok, false);
  assert.equal(arm64FlowNoJt.ok, false);
  if (!arm64FlowNoJt.ok) {
    assert.equal(arm64FlowNoJt.code, arm64VerNoJt.code);
  }

  // Negative: AArch64 `adr x18, #0x100; ret` (platform-reserved x18) fails closed even WITH jumpTableCtx.
  const arm64X18Bytes = bytesOf("12 08 00 10 c0 03 5f d6");
  const arm64VerX18 = verifyLeaf(arm64X18Bytes, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, arm64JtOk);
  const arm64FlowX18 = leafFlow(arm64X18Bytes, LEAF_ARM64_PROFILE, null, null, arm64JtOk);
  assert.equal(arm64VerX18.ok, false);
  assert.equal(arm64FlowX18.ok, false);
  if (!arm64FlowX18.ok) {
    assert.equal(arm64FlowX18.code, arm64VerX18.code);
  }

  // Positive + negative: AArch64 standalone `contract.rodata` deferral works in leafFlow too.
  // `adr x2, #12; ldr w0, [x2]; ret` (12 bytes of code, rodata starts at offset 12 aligned to 4).
  const arm64StandaloneRo = bytesOf("62 00 00 10 40 00 40 b9 c0 03 5f d6");
  const arm64RoContract: RoutineContract = {
    schema: "zerolang-contract-v1",
    id: "test/arm64_ro",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: arm64StandaloneRo.length,
    rodata: { sha256: "sha256:" + "1".repeat(64), bytes: 8, align: 4 },
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "x0", name: "res", kind: "int", width: 32, signed: false, min: 0, max: "profile.max_tracked" }],
      clobbers: ["x0", "x2"],
      preserves: ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const arm64ContractVer = verifyLeaf(arm64StandaloneRo, LEAF_ARM64_PROFILE, null, arm64RoContract);
  const arm64ContractFlow = leafFlow(arm64StandaloneRo, LEAF_ARM64_PROFILE, arm64RoContract);
  assert.equal(arm64ContractVer.ok, true, arm64ContractVer.message);
  assert.equal(arm64ContractFlow.ok, true);
  // Negative: shrinking contract.rodata.bytes below load width fails closed in leafFlow.
  const arm64ShrunkContract: RoutineContract = {
    ...arm64RoContract,
    rodata: { sha256: "sha256:" + "1".repeat(64), bytes: 2, align: 4 },
  };
  assert.equal(leafFlow(arm64StandaloneRo, LEAF_ARM64_PROFILE, arm64ShrunkContract).ok, false);
});

test("leafFlow threads allowedSyscalls on x86-64 and AArch64 and fails closed on unproved or unmodeled syscalls", () => {
  // x86-64: `mov eax, 39; syscall; ret` (offset 5 = getpid)
  const x64SysBytes = bytesOf("b8 27 00 00 00 0f 05 c3");
  const x64AllowedOk: AllowedRangeSyscalls = {
    offsets: new Set<number>([5]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[5, "getpid"]]),
  };
  const x64VerOk = verifyLeaf(x64SysBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, null, x64AllowedOk);
  const x64FlowOk = leafFlow(x64SysBytes, FUNC_V2_PROFILE, null, null, null, null, x64AllowedOk);
  assert.equal(x64VerOk.ok, true, x64VerOk.message);
  assert.equal(x64FlowOk.ok, true);
  if (x64FlowOk.ok) {
    assert.equal(x64FlowOk.steps.length, 3);
    assert.equal(x64FlowOk.steps[1]?.op, "syscall");
  }

  // Negative (x86-64): omitted allowedSyscalls or unmodeled syscall ("execve") fails closed.
  assert.equal(leafFlow(x64SysBytes, FUNC_V2_PROFILE).ok, false);
  const x64Unmodeled: AllowedRangeSyscalls = {
    offsets: new Set<number>([5]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[5, "execve"]]),
  };
  const x64VerBad = verifyLeaf(x64SysBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, null, x64Unmodeled);
  const x64FlowBad = leafFlow(x64SysBytes, FUNC_V2_PROFILE, null, null, null, null, x64Unmodeled);
  assert.equal(x64VerBad.ok, false);
  assert.equal(x64FlowBad.ok, false);
  if (!x64FlowBad.ok) {
    assert.equal(x64FlowBad.code, x64VerBad.code);
  }

  // AArch64: `movz x8, #172; svc #0; ret` (offset 4 = getpid)
  const arm64SysBytes = bytesOf("88 15 80 d2 01 00 00 d4 c0 03 5f d6");
  const arm64AllowedOk: AllowedRangeSyscalls = {
    offsets: new Set<number>([4]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[4, "getpid"]]),
  };
  const arm64VerOk = verifyLeaf(arm64SysBytes, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, null, arm64AllowedOk);
  const arm64FlowOk = leafFlow(arm64SysBytes, LEAF_ARM64_PROFILE, null, null, null, null, arm64AllowedOk);
  assert.equal(arm64VerOk.ok, true, arm64VerOk.message);
  assert.equal(arm64FlowOk.ok, true);
  if (arm64FlowOk.ok) {
    assert.equal(arm64FlowOk.steps.length, 3);
    assert.equal(arm64FlowOk.steps[1]?.op, "svc");
  }

  // Negative (AArch64): omitted allowedSyscalls, non-zero `svc #1`, or unmodeled syscall fails closed.
  assert.equal(leafFlow(arm64SysBytes, LEAF_ARM64_PROFILE).ok, false);
  const arm64Svc1Bytes = bytesOf("88 15 80 d2 21 00 00 d4 c0 03 5f d6");
  assert.equal(leafFlow(arm64Svc1Bytes, LEAF_ARM64_PROFILE, null, null, null, null, arm64AllowedOk).ok, false);
  const arm64Unmodeled: AllowedRangeSyscalls = {
    offsets: new Set<number>([4]),
    terminatingOffsets: new Set<number>(),
    namesByOffset: new Map<number, string>([[4, "execve"]]),
  };
  assert.equal(leafFlow(arm64SysBytes, LEAF_ARM64_PROFILE, null, null, null, null, arm64Unmodeled).ok, false);
});

test("leafFlow threads abiCtx on x86-64 and AArch64 and enforces caller-stack and preserved-register safety", () => {
  // x86-64 SysV with 16 bytes of caller stack: `mov rax, [rsp + 8]; ret`
  const x64CallerLoad = bytesOf("48 8b 44 24 08 c3");
  const sysvAbi = resolveForeignAbiContext({
    abi: "sysv",
    target: "linux-x86_64",
    signature: null,
    callerStackBytes: 16,
    profile: SIMD_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(sysvAbi.ok, true);
  const x64VerOk = verifyLeaf(x64CallerLoad, SIMD_PROFILE, null, null, null, "bytes", null, null, sysvAbi.verifyCtx);
  const x64FlowOk = leafFlow(x64CallerLoad, SIMD_PROFILE, null, null, null, sysvAbi.verifyCtx);
  assert.equal(x64VerOk.ok, true, x64VerOk.message);
  assert.equal(x64FlowOk.ok, true);

  // Negative (x86-64): without abiCtx, caller stack load fails closed.
  assert.equal(leafFlow(x64CallerLoad, SIMD_PROFILE).ok, false);
  // Negative (x86-64): reading return-address slot `[rsp + 0]` fails closed even with abiCtx.
  const x64RetAddrLoad = bytesOf("48 8b 04 24 c3");
  const x64FlowRetAddr = leafFlow(x64RetAddrLoad, SIMD_PROFILE, null, null, null, sysvAbi.verifyCtx);
  assert.equal(x64FlowRetAddr.ok, false);

  // Negative (x86-64 Win64): clobbering callee-saved xmm6 (`xorps xmm6, xmm6; ret`) fails closed under win64 abiCtx.
  const win64Abi = resolveForeignAbiContext({
    abi: "win64",
    target: "linux-x86_64",
    signature: null,
    callerStackBytes: 0,
    profile: SIMD_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(win64Abi.ok, true);
  const clobberXmm6 = bytesOf("0f 57 f6 c3");
  assert.equal(leafFlow(clobberXmm6, SIMD_PROFILE, null, null, null, sysvAbi.verifyCtx).ok, true);
  const win64FlowBad = leafFlow(clobberXmm6, SIMD_PROFILE, null, null, null, win64Abi.verifyCtx);
  const win64VerBad = verifyLeaf(clobberXmm6, SIMD_PROFILE, null, null, null, "bytes", null, null, win64Abi.verifyCtx);
  assert.equal(win64VerBad.ok, false);
  assert.equal(win64FlowBad.ok, false);
  if (!win64FlowBad.ok) {
    assert.equal(win64FlowBad.code, win64VerBad.code);
  }

  // AArch64 AAPCS64 with 16 bytes of caller stack: `ldr x0, [sp]; ret`
  const arm64CallerLoad = bytesOf("e0 03 40 f9 c0 03 5f d6");
  const aapcsAbi = resolveForeignAbiContext({
    abi: "aapcs64",
    target: "linux-aarch64",
    signature: null,
    callerStackBytes: 16,
    profile: LEAF_ARM64_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(aapcsAbi.ok, true);
  const arm64VerOk = verifyLeaf(arm64CallerLoad, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcsAbi.verifyCtx);
  const arm64FlowOk = leafFlow(arm64CallerLoad, LEAF_ARM64_PROFILE, null, null, null, aapcsAbi.verifyCtx);
  assert.equal(arm64VerOk.ok, true, arm64VerOk.message);
  assert.equal(arm64FlowOk.ok, true);
  // Negative (AArch64): without abiCtx or reading past callerStackBytes fails closed.
  assert.equal(leafFlow(arm64CallerLoad, LEAF_ARM64_PROFILE).ok, false);
  const arm64CallerOob = bytesOf("e0 0b 40 f9 c0 03 5f d6"); // ldr x0, [sp, #16]; ret
  assert.equal(leafFlow(arm64CallerOob, LEAF_ARM64_PROFILE, null, null, null, aapcsAbi.verifyCtx).ok, false);
});
