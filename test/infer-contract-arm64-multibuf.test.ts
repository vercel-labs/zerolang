import { test } from "node:test";
import assert from "node:assert/strict";

import { inferContract } from "../src/verify/infer-contract.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { buildCfg, type Cfg } from "../src/verify/cfg.ts";
import { emptyFrame, intVal, noWritten, topVal, type FlowState, type RegVal } from "../src/verify/domain.ts";
import { FUNC_ARM64_V2_PROFILE, LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { AVX512_PROFILE, FUNC_V2_PROFILE, LEAF_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";
import { proveLoopIterationBounds } from "../src/verify/loops.ts";
import { runCli } from "./harness.ts";

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function toHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

const W_RET = 0xd65f03c0;

test("positive: ARM64 3-operand add/subs loops, post-index pointer walk, shift-drain, and x86-64 lea loop parity", () => {
  // 1. ARM64 3-operand `add x2, x2, #1` indexed `(buf, len)` sum loop + self-zeroing `eor x2, x2, x2`.
  //    00: ca020042  eor x2, x2, x2
  //    04: d2800003  movz x3, #0
  //    08: eb01005f  cmp x2, x1
  //    0c: 540000a2  b.hs +20 (0x20)
  //    10: 38626804  ldrb w4, [x0, x2]
  //    14: 8b040063  add x3, x3, x4
  //    18: 91000442  add x2, x2, #1
  //    1c: 17fffffb  b -20 (0x08)
  //    20: aa0303e0  mov x0, x3
  //    24: d65f03c0  ret
  const arm64Sum = wordsToBytes([
    0xca020042,
    0xd2800003,
    0xeb01005f,
    0x540000a2,
    0x38626804,
    0x8b040063,
    0x91000442,
    0x17fffffb,
    0xaa0303e0,
    W_RET,
  ]);
  const resSum = inferContract(arm64Sum, { id: "buf/arm64_sum", profile: LEAF_ARM64_PROFILE });
  assert.equal(resSum.ok, true, resSum.ok ? "" : `${resSum.code}: ${resSum.message}`);
  if (resSum.ok) {
    assert.equal(resSum.contract.target, "linux-aarch64");
    assert.equal(resSum.contract.abi.stack_align, 16);
    assert.equal(resSum.contract.abi.params.length, 2);
    const p0 = resSum.contract.abi.params[0]!;
    assert.equal(p0.kind, "ptr");
    if (p0.kind === "ptr") {
      assert.equal(p0.reg, "x0");
      assert.equal(p0.access, "read");
      assert.deepEqual(p0.span_bytes, { op: "param", reg: "x1" });
    }
    assert.equal(resSum.contract.termination.kind, "bounded_loop");
    assert.deepEqual(resSum.contract.termination.max_iterations, { op: "const", value: 4097 });
  }

  // CLI parity check for ARM64 loop
  const cli = runCli(["infer-contract", "--target", "linux-aarch64", "--id", "buf/arm64_sum", "--hex", toHex(arm64Sum)]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const cliOut = JSON.parse(cli.stdout) as { ok: boolean; contract: { target: string; termination: { kind: string } } };
  assert.equal(cliOut.ok, true);
  assert.equal(cliOut.contract.target, "linux-aarch64");
  assert.equal(cliOut.contract.termination.kind, "bounded_loop");

  // 2. ARM64 `subs x1, x1, #1; b.ne loop` countdown with post-index writeback `ldrb w3, [x0], #1`!
  //    00: d2800002  movz x2, #0
  //    04: b40000a1  cbz x1, +20 (0x18)
  //    08: 38401403  ldrb w3, [x0], #1
  //    0c: 8b030042  add x2, x2, x3
  //    10: f1000421  subs x1, x1, #1
  //    14: 54ffffa1  b.ne -12 (0x08)
  //    18: aa0203e0  mov x0, x2
  //    1c: d65f03c0  ret
  const arm64Walk = wordsToBytes([
    0xd2800002,
    0xb40000a1,
    0x38401403,
    0x8b030042,
    0xf1000421,
    0x54ffffa1,
    0xaa0203e0,
    W_RET,
  ]);
  const resWalk = inferContract(arm64Walk, { id: "buf/arm64_walk", profile: LEAF_ARM64_PROFILE });
  assert.equal(resWalk.ok, true, resWalk.ok ? "" : `${resWalk.code}: ${resWalk.message}`);
  if (resWalk.ok) {
    assert.equal(resWalk.contract.abi.params.length, 2);
    const p0 = resWalk.contract.abi.params[0]!;
    assert.equal(p0.kind, "ptr");
    if (p0.kind === "ptr") {
      assert.equal(p0.reg, "x0");
      assert.deepEqual(p0.span_bytes, { op: "param", reg: "x1" });
    }
    assert.equal(resWalk.contract.termination.kind, "bounded_loop");
    assert.deepEqual(resWalk.contract.termination.max_iterations, { op: "const", value: 4097 });
  }

  // 3. ARM64 shift-drain loop (`lsr x0, x0, #1; cbnz x0, loop`) proves finite bit-width bound <= 65!
  //    00: d2800001  movz x1, #0
  //    04: b4000080  cbz x0, +16 (0x14)
  //    08: 91000421  add x1, x1, #1
  //    0c: d341fc00  lsr x0, x0, #1
  //    10: b5ffffc0  cbnz x0, -8 (0x08)
  //    14: aa0103e0  mov x0, x1
  //    18: d65f03c0  ret
  const arm64Shift = wordsToBytes([
    0xd2800001,
    0xb4000080,
    0x91000421,
    0xd341fc00,
    0xb5ffffc0,
    0xaa0103e0,
    W_RET,
  ]);
  const resShift = inferContract(arm64Shift, { id: "math/arm64_bitlen", profile: LEAF_ARM64_PROFILE });
  assert.equal(resShift.ok, true, resShift.ok ? "" : `${resShift.code}: ${resShift.message}`);
  if (resShift.ok) {
    const mi = resShift.contract.termination.max_iterations;
    assert.ok(mi !== null && mi.op === "const" && mi.value >= 64 && mi.value <= 65, `got ${JSON.stringify(mi)}`);
  }

  // 4. x86-64 parity: `lea rcx, [rcx + 2]` step-2 loop proves exact bound 50 (not 100)!
  //    00: 31 c9          xor ecx, ecx
  //    02: 83 f9 64       cmp ecx, 100
  //    05: 73 06          jae 0x0d
  //    07: 48 8d 49 02    lea rcx, [rcx + 2]
  //    0b: eb f5          jmp 0x02
  //    0d: 48 89 c8       mov rax, rcx
  //    10: c3             ret
  const x64LeaLoop = [
    0x31, 0xc9,
    0x83, 0xf9, 0x64,
    0x73, 0x06,
    0x48, 0x8d, 0x49, 0x02,
    0xeb, 0xf5,
    0x48, 0x89, 0xc8,
    0xc3,
  ];
  const resLea = inferContract(x64LeaLoop, { id: "loop/x64_lea_step2", profile: LEAF_PROFILE });
  assert.equal(resLea.ok, true, resLea.ok ? "" : `${resLea.code}: ${resLea.message}`);
  if (resLea.ok) {
    const mi = resLea.contract.termination.max_iterations;
    assert.ok(mi !== null && mi.op === "const" && mi.value === 51, `expected 51, got ${JSON.stringify(mi)}`);
  }
});

test("positive & negative: sibling loops sum (no product overflow) while nested loops multiply", () => {
  // 1. Positive ARM64: two sequential (sibling) 32768-iter loops -> sum = 65536 <= MAX_TRACKED!
  //    (Multiplying 32768 * 32768 = 1,073,741,824 would exceed MAX_TRACKED and fail!)
  //    00: d2900002  movz x2, #32768
  //    04: f1000442  subs x2, x2, #1
  //    08: 54ffffe1  b.ne -4 (0x04)
  //    0c: d2900003  movz x3, #32768
  //    10: f1000463  subs x3, x3, #1
  //    14: 54ffffe1  b.ne -4 (0x10)
  //    18: d2800000  movz x0, #0
  //    1c: d65f03c0  ret
  const arm64Siblings = wordsToBytes([
    0xd2900002,
    0xf1000442,
    0x54ffffe1,
    0xd2900003,
    0xf1000463,
    0x54ffffe1,
    0xd2800000,
    W_RET,
  ]);
  const resSib = inferContract(arm64Siblings, { id: "loop/arm64_siblings", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(resSib.ok, true, resSib.ok ? "" : `${resSib.code}: ${resSib.message}`);
  if (resSib.ok) {
    assert.equal(resSib.contract.termination.kind, "bounded_loop");
    assert.deepEqual(resSib.contract.termination.max_iterations, { op: "const", value: 65538 });
  }

  // 2. Positive ARM64: nested loop (outer 10 updates -> 11 header visits, inner 20 updates -> 21 header visits)
  //    -> nested_bounded_loop, bound = 11 + 11 * 21 = 242!
  //    00: d2800142  movz x2, #10
  //    04: d2800283  movz x3, #20
  //    08: f1000463  subs x3, x3, #1
  //    0c: 54ffffe1  b.ne -4 (0x08)
  //    10: f1000442  subs x2, x2, #1
  //    14: 54ffff81  b.ne -16 (0x04)
  //    18: d2800000  movz x0, #0
  //    1c: d65f03c0  ret
  const arm64Nested = wordsToBytes([
    0xd2800142,
    0xd2800283,
    0xf1000463,
    0x54ffffe1,
    0xf1000442,
    0x54ffff81,
    0xd2800000,
    W_RET,
  ]);
  const resNest = inferContract(arm64Nested, { id: "loop/arm64_nested", profile: LEAF_ARM64_PROFILE });
  assert.equal(resNest.ok, true, resNest.ok ? "" : `${resNest.code}: ${resNest.message}`);
  if (resNest.ok) {
    assert.equal(resNest.contract.termination.kind, "nested_bounded_loop");
    assert.deepEqual(resNest.contract.termination.max_iterations, { op: "const", value: 242 });
  }

  // 3. Negative ARM64: unbounded loop (`b .`) fails closed!
  const arm64Inf = wordsToBytes([0x14000000]);
  const resInf = inferContract(arm64Inf, { id: "loop/arm64_inf", profile: LEAF_ARM64_PROFILE });
  assert.equal(resInf.ok, false);
  assert.equal(resInf.code, "non-monotone-back-edge");

  // 4. Negative ARM64: nested loop product exceeding MAX_TRACKED (65536 * 65536) fails closed!
  const arm64HugeNested = wordsToBytes([
    0xd2a00022, // movz x2, #65536
    0xd2a00023, // movz x3, #65536
    0xf1000463, // subs x3, x3, #1
    0x54ffffe1, // b.ne -4
    0xf1000442, // subs x2, x2, #1
    0x54ffff81, // b.ne -16
    0xd2800000, // movz x0, #0
    W_RET,
  ]);
  const resHuge = inferContract(arm64HugeNested, { id: "loop/arm64_huge_nested", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(resHuge.ok, false, "nested loop product > MAX_TRACKED must fail closed");
  assert.equal(resHuge.code, "contract-inference-failed");
});

test("positive & negative: ARM64 and x86-64 callee-saved spills and argument/pointer stack spills", () => {
  // 1. Positive ARM64: callee-saved `stp x19, x20, [sp, #-16]!` / `ldp x19, x20, [sp], #16`!
  const arm64StpLdp = wordsToBytes([
    0xa9bf53f3, // stp x19, x20, [sp, #-16]!
    0xaa0003f3, // mov x19, x0
    0x91000660, // add x0, x19, #1
    0xa8c153f3, // ldp x19, x20, [sp], #16
    W_RET,
  ]);
  const resStp = inferContract(arm64StpLdp, { id: "spill/arm64_stp_ldp", profile: LEAF_ARM64_PROFILE });
  assert.equal(resStp.ok, true, resStp.ok ? "" : `${resStp.code}: ${resStp.message}`);
  if (resStp.ok) {
    assert.equal(resStp.contract.abi.preserves.includes("x19"), true);
    assert.equal(resStp.contract.abi.preserves.includes("x20"), true);
    assert.equal(resStp.contract.abi.clobbers.includes("x19"), false);
    assert.equal(resStp.contract.abi.stack_bytes, 16);
    assert.equal(resStp.contract.abi.stack_align, 16);
  }

  // 2. Positive ARM64: pointer AND length spilled via `stp x0, x1, [sp, #-16]!`, clobbered,
  //    reloaded into `x9, x10`, and used in an indexed scan loop!
  //    00: a9bf07e0  stp x0, x1, [sp, #-16]!
  //    04: d2800000  movz x0, #0        (clobber x0!)
  //    08: d2800002  movz x2, #0
  //    0c: a8c12be9  ldp x9, x10, [sp], #16
  //    10: eb0a005f  cmp x2, x10
  //    14: 540000a2  b.hs +20 (0x28)
  //    18: 38626924  ldrb w4, [x9, x2]
  //    1c: 8b040000  add x0, x0, x4
  //    20: 91000442  add x2, x2, #1
  //    24: 17fffffb  b -20 (0x10)
  //    28: d65f03c0  ret
  const arm64ArgSpill = wordsToBytes([
    0xa9bf07e0,
    0xd2800000,
    0xd2800002,
    0xa8c12be9,
    0xeb0a005f,
    0x540000a2,
    0x38626924,
    0x8b040000,
    0x91000442,
    0x17fffffb,
    W_RET,
  ]);
  const resArgSpill = inferContract(arm64ArgSpill, { id: "spill/arm64_arg_spill", profile: LEAF_ARM64_PROFILE });
  assert.equal(resArgSpill.ok, true, resArgSpill.ok ? "" : `${resArgSpill.code}: ${resArgSpill.message}`);
  if (resArgSpill.ok) {
    assert.equal(resArgSpill.contract.abi.stack_bytes, 16);
    assert.equal(resArgSpill.contract.abi.params.length, 2);
    const p0 = resArgSpill.contract.abi.params[0]!;
    assert.equal(p0.kind, "ptr");
    if (p0.kind === "ptr") {
      assert.equal(p0.reg, "x0");
      assert.deepEqual(p0.span_bytes, { op: "param", reg: "x1" });
    }
  }

  // 3. Positive x86-64 parity: frame-spill callee-saved `rbx` + pointer `rdi` without push/pop!
  //    00: 48 83 ec 10       sub rsp, 16
  //    04: 48 89 1c 24       mov [rsp], rbx
  //    08: 48 89 7c 24 08    mov [rsp + 8], rdi
  //    0d: 31 ff             xor edi, edi
  //    0f: 48 8b 5c 24 08    mov rbx, [rsp + 8]
  //    14: 8b 03             mov eax, dword ptr [rbx]
  //    16: 48 8b 1c 24       mov rbx, [rsp]
  //    1a: 48 83 c4 10       add rsp, 16
  //    1e: c3                ret
  const x64FrameSpill = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0x89, 0x1c, 0x24,
    0x48, 0x89, 0x7c, 0x24, 0x08,
    0x31, 0xff,
    0x48, 0x8b, 0x5c, 0x24, 0x08,
    0x8b, 0x03,
    0x48, 0x8b, 0x1c, 0x24,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];
  const resX64Spill = inferContract(x64FrameSpill, { id: "spill/x64_frame", profile: FUNC_V2_PROFILE });
  assert.equal(resX64Spill.ok, true, resX64Spill.ok ? "" : `${resX64Spill.code}: ${resX64Spill.message}`);
  if (resX64Spill.ok) {
    assert.equal(resX64Spill.contract.abi.preserves.includes("rbx"), true);
    assert.equal(resX64Spill.contract.abi.stack_bytes, 16);
    const p0 = resX64Spill.contract.abi.params[0]!;
    assert.equal(p0.kind, "ptr");
    if (p0.kind === "ptr") {
      assert.equal(p0.reg, "rdi");
      assert.deepEqual(p0.span_bytes, { op: "const", value: 4 });
    }
  }

  // 4. Negative ARM64: clobber callee-saved `x19` without save/restore -> fails closed (`stack-imbalance`).
  const badClobberX19 = wordsToBytes([0xaa0003f3, W_RET]);
  const rBad19 = inferContract(badClobberX19, { id: "spill/bad_x19", profile: LEAF_ARM64_PROFILE });
  assert.equal(rBad19.ok, false);
  assert.equal(rBad19.code, "stack-imbalance");

  // 5. Negative ARM64: swapped restore `stp x19, x20; ldp x20, x19` -> fails closed (`stack-imbalance`).
  const badSwap = wordsToBytes([0xa9bf53f3, 0xa8c14ff4, W_RET]);
  const rSwap = inferContract(badSwap, { id: "spill/bad_swap", profile: LEAF_ARM64_PROFILE });
  assert.equal(rSwap.ok, false);
  assert.equal(rSwap.code, "stack-imbalance");

  // 6. Negative ARM64: narrow overwrite `str w1, [sp]` corrupts spilled pointer `x0` -> fails closed (`illegal-memory-access`).
  const badNarrowOverwrite = wordsToBytes([
    0xd10043ff, // sub sp, sp, #16
    0xf90003e0, // str x0, [sp]
    0xb90003e1, // str w1, [sp] (clobbers low 4 bytes of spilled ptr!)
    0xf94003e9, // ldr x9, [sp]
    0xb9400120, // ldr w0, [x9]
    0x910043ff, // add sp, sp, #16
    W_RET,
  ]);
  const rNarrow = inferContract(badNarrowOverwrite, { id: "spill/bad_narrow", profile: LEAF_ARM64_PROFILE });
  assert.equal(rNarrow.ok, false);
  assert.equal(rNarrow.code, "illegal-memory-access");

  // 7. Negative x86-64: clobber `rbx` without save/restore -> fails closed (`stack-imbalance`).
  const badClobberRbx = [0x48, 0x89, 0xfb, 0xc3]; // mov rbx, rdi; ret
  const rBadRbx = inferContract(badClobberRbx, { id: "spill/bad_rbx", profile: LEAF_PROFILE });
  assert.equal(rBadRbx.ok, false);
  assert.equal(rBadRbx.code, "stack-imbalance");
});

test("positive & negative: multi-buffer (3-buf, 2-read, 2-write, separate lengths, memset) on ARM64 and x86-64", () => {
  // 1. Positive ARM64: 3-buffer `vec_add(dst=x0, src0=x1, src1=x2, len=x3)`!
  //    00: d2800004  movz x4, #0
  //    04: eb03009f  cmp x4, x3
  //    08: 540000e2  b.hs +28 (0x24)
  //    0c: 38646825  ldrb w5, [x1, x4]
  //    10: 38646846  ldrb w6, [x2, x4]
  //    14: 0b0600a5  add w5, w5, w6
  //    18: 38246805  strb w5, [x0, x4]
  //    1c: 91000484  add x4, x4, #1
  //    20: 17fffff9  b -28 (0x04)
  //    24: aa0303e0  mov x0, x3
  //    28: d65f03c0  ret
  const arm64VecAdd = wordsToBytes([
    0xd2800004,
    0xeb03009f,
    0x540000e2,
    0x38646825,
    0x38646846,
    0x0b0600a5,
    0x38246805,
    0x91000484,
    0x17fffff9,
    0xaa0303e0,
    W_RET,
  ]);
  const res3 = inferContract(arm64VecAdd, { id: "buf/arm64_vec_add", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(res3.ok, true, res3.ok ? "" : `${res3.code}: ${res3.message}`);
  if (res3.ok) {
    assert.equal(res3.contract.abi.params.length, 4);
    assert.deepEqual(
      res3.contract.abi.params.map((p) => [p.reg, p.name, p.kind]),
      [
        ["x0", "dst", "ptr"],
        ["x1", "src0", "ptr"],
        ["x2", "src1", "ptr"],
        ["x3", "len", "int"],
      ],
    );
    assert.deepEqual(res3.contract.memory.disjoint_pairs, [
      ["x0", "x1"],
      ["x0", "x2"],
    ]);
    assert.equal(res3.contract.memory.side_effect_class, "mem_write");
  }

  // 2. Positive x86-64 parity: 3-buffer `vec_add(dst=rdi, src0=rsi, src1=rdx, len=rcx)`!
  //    00: 45 31 c0          xor r8d, r8d
  //    03: 49 39 c8          cmp r8, rcx
  //    06: 73 12             jae 0x1a
  //    08: 42 8a 04 06       mov al, byte ptr [rsi + r8]
  //    0c: 42 02 04 02       add al, byte ptr [rdx + r8]
  //    10: 42 88 04 07       mov byte ptr [rdi + r8], al
  //    14: 49 ff c0          inc r8
  //    17: eb ea             jmp 0x03
  //    19: 90                nop (padding -> jae 0x19 -> rel8 = 0x19 - 0x08 = 0x11)
  const x64VecAdd = [
    0x45, 0x31, 0xc0,
    0x49, 0x39, 0xc8,
    0x73, 0x11,
    0x42, 0x8a, 0x04, 0x06,
    0x42, 0x02, 0x04, 0x02,
    0x42, 0x88, 0x04, 0x07,
    0x49, 0xff, 0xc0,
    0xeb, 0xea,
    0x48, 0x89, 0xc8,
    0xc3,
  ];
  const resX643 = inferContract(x64VecAdd, { id: "buf/x64_vec_add", profile: FUNC_V2_PROFILE });
  assert.equal(resX643.ok, true, resX643.ok ? "" : `${resX643.code}: ${resX643.message}`);
  if (resX643.ok) {
    assert.deepEqual(resX643.contract.memory.disjoint_pairs, [
      ["rdi", "rsi"],
      ["rdi", "rdx"],
    ]);
    assert.equal(resX643.contract.abi.params.length, 4);
  }

  // 3. Positive ARM64: 2 read-only buffers (`sum_pair(src0=x0, src1=x1, len=x2)`) -> unique names, empty disjoint_pairs, pure!
  const arm64TwoRead = wordsToBytes([
    0xd2800003, // 00: movz x3, #0 (acc)
    0xd2800004, // 04: movz x4, #0 (idx)
    0xeb02009f, // 08: cmp x4, x2
    0x540000e2, // 0c: b.hs +28 (0x28)
    0x38646805, // 10: ldrb w5, [x0, x4]
    0x38646826, // 14: ldrb w6, [x1, x4]
    0x8b050063, // 18: add x3, x3, x5
    0x8b060063, // 1c: add x3, x3, x6
    0x91000484, // 20: add x4, x4, #1
    0x17fffff9, // 24: b -28 (0x08)
    0xaa0303e0, // 28: mov x0, x3
    W_RET,      // 2c: ret
  ]);
  const res2R = inferContract(arm64TwoRead, { id: "buf/arm64_two_read", profile: LEAF_ARM64_PROFILE });
  assert.equal(res2R.ok, true, res2R.ok ? "" : `${res2R.code}: ${res2R.message}`);
  if (res2R.ok) {
    assert.deepEqual(res2R.contract.abi.params.map((p) => p.name), ["src0", "src1", "len"]);
    assert.deepEqual(res2R.contract.memory.disjoint_pairs, []);
    assert.equal(res2R.contract.memory.side_effect_class, "pure");
  }

  // 4. Positive ARM64: 2 writable buffers (`swap(dst0=x0, dst1=x1, len=x2)`) -> unique names dst0/dst1, disjoint!
  const arm64TwoWrite = wordsToBytes([
    0xd2800003, // 00: movz x3, #0 (idx)
    0xeb02007f, // 04: cmp x3, x2
    0x540000e2, // 08: b.hs +28 (0x24)
    0x38636805, // 0c: ldrb w5, [x0, x3]
    0x38636826, // 10: ldrb w6, [x1, x3]
    0x38236806, // 14: strb w6, [x0, x3]
    0x38236825, // 18: strb w5, [x1, x3]
    0x91000463, // 1c: add x3, x3, #1
    0x17fffff9, // 20: b -28 (0x04)
    0xaa0203e0, // 24: mov x0, x2
    W_RET,      // 28: ret
  ]);
  const res2W = inferContract(arm64TwoWrite, { id: "buf/arm64_swap", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(res2W.ok, true, res2W.ok ? "" : `${res2W.code}: ${res2W.message}`);
  if (res2W.ok) {
    assert.deepEqual(res2W.contract.abi.params.map((p) => p.name), ["dst0", "dst1", "len"]);
    assert.deepEqual(res2W.contract.memory.disjoint_pairs, [["x0", "x1"]]);
  }

  // 5. Positive ARM64: separate interleaved lengths `(src=x0, len0=x1, dst=x2, len1=x3)` with `cmp x1, x3; b.ne fail`!
  const arm64SepLen = wordsToBytes([
    0xeb03003f, // 00: cmp x1, x3
    0x540000e1, // 04: b.ne +28 (0x20)
    0xd2800004, // 08: movz x4, #0
    0xeb01009f, // 0c: cmp x4, x1
    0x540000a2, // 10: b.hs +20 (0x24)
    0x38646805, // 14: ldrb w5, [x0, x4]
    0x38246845, // 18: strb w5, [x2, x4]
    0x91000484, // 1c: add x4, x4, #1
    0x17fffffb, // 20: b -20 (0x0c)  <-- wait: b.ne target should be 0x24!
    0xaa0103e0, // 24: mov x0, x1
    W_RET,      // 28: ret
  ]);
  // Fix b.ne at 0x04 -> target 0x24 (delta = +32 = 8 words -> 0x54000101):
  arm64SepLen[4] = 0x01;
  arm64SepLen[5] = 0x01;
  arm64SepLen[6] = 0x00;
  arm64SepLen[7] = 0x54;
  const resSep = inferContract(arm64SepLen, { id: "buf/arm64_sep_len", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(resSep.ok, true, resSep.ok ? "" : `${resSep.code}: ${resSep.message}`);
  if (resSep.ok) {
    assert.deepEqual(resSep.contract.abi.params.map((p) => [p.reg, p.name]), [
      ["x0", "src"],
      ["x1", "len0"],
      ["x2", "dst"],
      ["x3", "len1"],
    ]);
    const pSrc = resSep.contract.abi.params[0]!;
    const pDst = resSep.contract.abi.params[2]!;
    assert.equal(pSrc.kind, "ptr");
    assert.equal(pDst.kind, "ptr");
    if (pSrc.kind === "ptr" && pDst.kind === "ptr") {
      assert.deepEqual(pSrc.span_bytes, { op: "param", reg: "x1" });
      assert.deepEqual(pDst.span_bytes, { op: "param", reg: "x3" });
    }
    assert.deepEqual(resSep.contract.memory.disjoint_pairs, [["x0", "x2"]]);
  }

  // 6. Negative ARM64: separate lengths `(x0, x1, x2, x3)` WITHOUT equality guard `cmp x1, x3; b.ne` ->
  //    if caller passes `x3` without proving `x3 === x1` (e.g. only `cmp x1, x3` with no branch, or writing `x3`),
  //    `verifyLeaf` MUST fail closed with `illegal-memory-access`!
  const arm64SepLenNoGuard = wordsToBytes([
    0xeb03003f, // 00: cmp x1, x3 (no branch -> x3 not proven equal to x1!)
    0xd2800004, // 04: movz x4, #0
    0xeb01009f, // 08: cmp x4, x1
    0x540000a2, // 0c: b.hs +20 (0x20)
    0x38646805, // 10: ldrb w5, [x0, x4]
    0x38246845, // 14: strb w5, [x2, x4]
    0x91000484, // 18: add x4, x4, #1
    0x17fffffb, // 1c: b -20 (0x08)
    0xaa0103e0, // 20: mov x0, x1
    W_RET,      // 24: ret
  ]);
  const resSepBad = inferContract(arm64SepLenNoGuard, { id: "buf/arm64_sep_bad", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(resSepBad.ok, false, "unguarded separate-length buffer write must fail closed");
  assert.equal(resSepBad.code, "illegal-memory-access");

  // 7. Positive ARM64: `memset(dst=x0, val=x1, len=x2)` (scalar value BEFORE length!)
  //    Guard evidence (`cmp x3, x2`) binds `x0 -> x2` (NOT `x1`)!
  const arm64Memset = wordsToBytes([
    0xd2800003, // 00: movz x3, #0
    0xeb02007f, // 04: cmp x3, x2
    0x54000082, // 08: b.hs +16 (0x18)
    0x38236801, // 0c: strb w1, [x0, x3]
    0x91000463, // 10: add x3, x3, #1
    0x17fffffc, // 14: b -16 (0x04)
    0xaa0203e0, // 18: mov x0, x2
    W_RET,      // 1c: ret
  ]);
  const resMemset = inferContract(arm64Memset, { id: "buf/arm64_memset", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(resMemset.ok, true, resMemset.ok ? "" : `${resMemset.code}: ${resMemset.message}`);
  if (resMemset.ok) {
    const pDst = resMemset.contract.abi.params[0]!;
    assert.equal(pDst.kind, "ptr");
    if (pDst.kind === "ptr") {
      assert.deepEqual(pDst.span_bytes, { op: "param", reg: "x2" });
    }
    const pVal = resMemset.contract.abi.params[1]!;
    assert.equal(pVal.kind, "int");
    if (pVal.kind === "int") {
      assert.equal(pVal.reg, "x1");
      assert.equal(pVal.max, "profile.max_u64");
    }
  }
});

test("positive & negative: pointer returns (ptr_alias & ptr), SIMD/NEON v2 alignment, and jump tables", () => {
  // 1. Positive ARM64: `memcpy`-style returning untouched `dst` in `x0` -> `ptr_alias` return!
  const arm64MemcpyRetDst = wordsToBytes([
    0xd2800003, // 00: movz x3, #0
    0xeb02007f, // 04: cmp x3, x2
    0x540000a2, // 08: b.hs +20 (0x1c)
    0x38636824, // 0c: ldrb w4, [x1, x3]
    0x38236804, // 10: strb w4, [x0, x3]
    0x91000463, // 14: add x3, x3, #1
    0x17fffffb, // 18: b -20 (0x04)
    W_RET,      // 1c: ret  (returns original dst in x0!)
  ]);
  const resAlias = inferContract(arm64MemcpyRetDst, { id: "buf/arm64_memcpy_ret", profile: FUNC_ARM64_V2_PROFILE });
  assert.equal(resAlias.ok, true, resAlias.ok ? "" : `${resAlias.code}: ${resAlias.message}`);
  if (resAlias.ok) {
    assert.equal(resAlias.contract.abi.returns.length, 1);
    assert.deepEqual(resAlias.contract.abi.returns[0], {
      reg: "x0",
      name: "result",
      kind: "ptr_alias",
      same_as_param: "x0",
    });
  }

  // 2. Positive ARM64: offset pointer return (`cmp x1, #4; b.lo done; ldr w2, [x0]; add x0, x0, #4; done: ret`) -> `kind: "ptr"`!
  const arm64OffsetPtr = wordsToBytes([
    0xf100103f, // 00: cmp x1, #4
    0x54000063, // 04: b.lo +12 (0x10)
    0xb9400002, // 08: ldr w2, [x0]
    0x91001000, // 0c: add x0, x0, #4
    W_RET,      // 10: ret
  ]);
  const resPtrRet = inferContract(arm64OffsetPtr, { id: "buf/arm64_advance4", profile: LEAF_ARM64_PROFILE });
  assert.equal(resPtrRet.ok, true, resPtrRet.ok ? "" : `${resPtrRet.code}: ${resPtrRet.message}`);
  if (resPtrRet.ok) {
    assert.equal(resPtrRet.contract.abi.returns.length, 1);
    const r0 = resPtrRet.contract.abi.returns[0]!;
    assert.equal(r0.kind, "ptr");
    if (r0.kind === "ptr") {
      assert.equal(r0.reg, "x0");
      assert.equal(r0.region, "buf");
      assert.equal(r0.nullable, false);
    }
  }

  // 3. Positive x86-64 SIMD v2: aligned 16B copy `movaps xmm0, [rsi]; movaps [rdi], xmm0; ret`
  //    infers `zerolang-contract-v2`, `align: 16` on both pointers, and `xmm0` in clobbers!
  const x64SimdCopy = [
    0x0f, 0x28, 0x06, // movaps xmm0, [rsi]
    0x0f, 0x29, 0x07, // movaps [rdi], xmm0
    0xc3,             // ret
  ];
  const resSimd = inferContract(x64SimdCopy, { id: "simd/copy16", profile: SIMD_PROFILE });
  assert.equal(resSimd.ok, true, resSimd.ok ? "" : `${resSimd.code}: ${resSimd.message}`);
  if (resSimd.ok) {
    assert.equal(resSimd.contract.schema, "zerolang-contract-v2");
    assert.equal(resSimd.contract.abi.clobbers.includes("xmm0"), true);
    assert.equal(resSimd.contract.abi.preserves.includes("xmm1"), true);
    for (const p of resSimd.contract.abi.params) {
      assert.equal(p.kind, "ptr");
      if (p.kind === "ptr") {
        assert.equal(p.align, 16);
        assert.deepEqual(p.span_bytes, { op: "const", value: 16 });
      }
    }
  }

  // 4. Negative x86-64 SIMD: misaligned `movaps xmm0, [rdi + 4]; ret` still fails closed even with align=16 on rdi!
  const x64SimdMisaligned = [0x0f, 0x28, 0x47, 0x04, 0xc3];
  const resSimdBad = inferContract(x64SimdMisaligned, { id: "simd/bad_align", profile: SIMD_PROFILE });
  assert.equal(resSimdBad.ok, false);
  assert.equal(resSimdBad.code, "unaligned-memory-access");

  // 5. Positive ARM64 NEON v2: `ld1 {v0.16b}, [x0]; st1 {v0.16b}, [x1]; ret`
  const arm64NeonCopy = wordsToBytes([
    0x4c407000, // ld1 {v0.16b}, [x0]
    0x4c007020, // st1 {v0.16b}, [x1]
    W_RET,
  ]);
  const resNeon = inferContract(arm64NeonCopy, { id: "neon/copy16", profile: NEON_ARM64_PROFILE });
  assert.equal(resNeon.ok, true, resNeon.ok ? "" : `${resNeon.code}: ${resNeon.message}`);
  if (resNeon.ok) {
    assert.equal(resNeon.contract.schema, "zerolang-contract-v2");
    assert.equal(resNeon.contract.abi.clobbers.includes("v0"), true);
    assert.equal(resNeon.contract.abi.preserves.includes("v8"), true);
  }

  // 6. Negative ARM64 NEON: writing callee-saved `v8` (`ld1 {v8.16b}, [x0]; ret`) fails closed!
  const arm64NeonBadV8 = wordsToBytes([0x4c407008, W_RET]);
  const resNeonBad = inferContract(arm64NeonBadV8, { id: "neon/bad_v8", profile: NEON_ARM64_PROFILE });
  assert.equal(resNeonBad.ok, false);
  assert.equal(resNeonBad.code, "preserved-register");

  // 7. Positive & Negative ARM64 jump-table switch threaded through `jumpTableCtx`!
  //    00: f0ffffe9  adrp x9, -1 page (0x400000 from 0x401000)
  //    04: 91100129  add x9, x9, #0x400 (roVa = 0x400400)
  //    08: 92400402  and x2, x0, #3     (index in 0..3)
  //    0c: b8a27923  ldrsw x3, [x9, x2, lsl #2]
  //    10: 8b030123  add x3, x9, x3
  //    14: d61f0060  br x3
  //    18: d2800020  movz x0, #1
  //    1c: d65f03c0  ret
  //    20: d2800040  movz x0, #2
  //    24: d65f03c0  ret
  const codeVa = 0x401000;
  const roVa = 0x400400;
  const arm64Switch = wordsToBytes([
    0xf0ffffe9,
    0x91100129,
    0x92400402,
    0xb8a27923,
    0x8b030123,
    0xd61f0060,
    0xd2800020,
    W_RET,
    0xd2800040,
    W_RET,
  ]);
  const roBytes = [
    ...le32(codeVa + 0x18 - roVa),
    ...le32(codeVa + 0x20 - roVa),
    ...le32(codeVa + 0x18 - roVa),
    ...le32(codeVa + 0x20 - roVa),
  ];
  const jtCtx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
  const resJt = inferContract(arm64Switch, {
    id: "ctrl/arm64_switch",
    profile: LEAF_ARM64_PROFILE,
    jumpTableCtx: jtCtx,
  });
  assert.equal(resJt.ok, true, resJt.ok ? "" : `${resJt.code}: ${resJt.message}`);
  if (resJt.ok) {
    assert.equal(resJt.contract.abi.returns.length, 1);
    const r0 = resJt.contract.abi.returns[0]!;
    assert.equal(r0.kind, "int");
    if (r0.kind === "int") {
      assert.equal(r0.min, 1);
      assert.equal(r0.max, 2);
    }
  }

  // Negative: same switch routine WITHOUT `jumpTableCtx` MUST fail closed!
  const resJtNoCtx = inferContract(arm64Switch, {
    id: "ctrl/arm64_switch_no_ctx",
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(resJtNoCtx.ok, false, "indirect jump without jumpTableCtx must fail closed");

  // 8. Positive x86-64 jump-table parity threaded through `jumpTableCtx`!
  //    00: 48 8d 0d <rel32>  lea rcx, [rip + table]  (next = 0x401007)
  //    07: 48 89 fa          mov rdx, rdi
  //    0a: 83 e2 01          and edx, 1
  //    0d: 48 63 04 91       movsxd rax, dword ptr [rcx + rdx*4]
  //    11: 48 01 c8          add rax, rcx
  //    14: ff e0             jmp rax
  //    16: b8 01 00 00 00    mov eax, 1
  //    1b: c3                ret
  //    1c: b8 02 00 00 00    mov eax, 2
  //    21: c3                ret
  const x64TableVa = 0x402000;
  const x64Switch = [
    0x48, 0x8d, 0x0d, ...le32(x64TableVa - (codeVa + 0x07)),
    0x48, 0x89, 0xfa,
    0x83, 0xe2, 0x01,
    0x48, 0x63, 0x04, 0x91,
    0x48, 0x01, 0xc8,
    0xff, 0xe0,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xc3,
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const x64RoBytes = [
    ...le32(codeVa + 0x16 - x64TableVa),
    ...le32(codeVa + 0x1c - x64TableVa),
  ];
  const x64JtCtx: JumpTableContext = { codeVa, roRegions: [{ va: x64TableVa, bytes: x64RoBytes }], isPie: true };
  const resX64Jt = inferContract(x64Switch, {
    id: "ctrl/x64_switch",
    profile: FUNC_V2_PROFILE,
    jumpTableCtx: x64JtCtx,
  });
  assert.equal(resX64Jt.ok, true, resX64Jt.ok ? "" : `${resX64Jt.code}: ${resX64Jt.message}`);
  if (resX64Jt.ok) {
    const r0 = resX64Jt.contract.abi.returns[0]!;
    assert.equal(r0.kind, "int");
    if (r0.kind === "int") {
      assert.equal(r0.min, 1);
      assert.equal(r0.max, 2);
    }
  }
});

test("security & review regressions: multi-back-edge constant transitions, pre-exit-test nested children, and AVX-512 xmm16-31 clobbers", () => {
  // 1a. Security finding (1) end-to-end: AArch64 single constant-transition loop (`0 -> 5`)
  //     infers `bound = constTargets.size = 1`, `headerVisits = 2`.
  const arm64ConstSingle = wordsToBytes([
    0xd2800002, // 00: movz x2, #0
    0xf100145f, // 04: cmp x2, #5  (header)
    0x54000062, // 08: b.hs +12 (0x14)
    0xd28000a2, // 0c: movz x2, #5
    0x17fffffd, // 10: b -12 (0x04)
    0xaa0203e0, // 14: mov x0, x2
    W_RET,      // 18: ret
  ]);
  const resConstSingle = inferContract(arm64ConstSingle, {
    id: "loop/arm64_const_1step",
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(resConstSingle.ok, true, resConstSingle.ok ? "" : `${resConstSingle.code}: ${resConstSingle.message}`);
  if (resConstSingle.ok) {
    assert.equal(resConstSingle.contract.termination.kind, "bounded_loop");
    assert.deepEqual(resConstSingle.contract.termination.max_iterations, { op: "const", value: 2 });
  }

  // 1b. Security finding (1) multi-back-edge: AArch64 header with 3 distinct monotone constant
  //     transitions (0 -> 1 -> 2 -> 3) across 3 back edges MUST derive `bound = 3` (3 updates /
  //     4 header visits), NEVER a hardcoded 2!
  const arm64ConstStateMachine = wordsToBytes([
    0xd2800002, // 00 (idx 0):  movz x2, #0
    0xf100005f, // 04 (idx 1):  cmp x2, #0         (header)
    0x54000061, // 08 (idx 2):  b.ne +12 (0x14)
    0xd2800022, // 0c (idx 3):  movz x2, #1
    0x17fffffd, // 10 (idx 4):  b -12 (0x04)       (back-edge 1: 0 -> 1)
    0xf100045f, // 14 (idx 5):  cmp x2, #1
    0x54000061, // 18 (idx 6):  b.ne +12 (0x24)
    0xd2800042, // 1c (idx 7):  movz x2, #2
    0x17fffff9, // 20 (idx 8):  b -28 (0x04)       (back-edge 2: 1 -> 2)
    0xf100085f, // 24 (idx 9):  cmp x2, #2
    0x54000061, // 28 (idx 10): b.ne +12 (0x34)
    0xd2800062, // 2c (idx 11): movz x2, #3
    0x17fffff5, // 30 (idx 12): b -44 (0x04)       (back-edge 3: 2 -> 3)
    0xaa0203e0, // 34 (idx 13): mov x0, x2
    W_RET,      // 38 (idx 14): ret
  ]);
  const decConst = decodeArm64Leaf(arm64ConstStateMachine);
  assert.equal(decConst.ok, true);
  if (decConst.ok) {
    const idxMap = new Map<number, number>();
    for (let i = 0; i < decConst.insns.length; i++) idxMap.set(decConst.insns[i]!.offset, i);
    const builtConst = buildCfg(decConst.insns, idxMap, arm64ConstStateMachine.length);
    assert.equal(builtConst.ok, true);
    if (builtConst.ok) {
      const perEdgeCfg: Cfg = {
        ...builtConst.cfg,
        loops: [
          { header: 1, back: 4, body: [1, 2, 3, 4], backs: [4, 8, 12] },
          { header: 1, back: 8, body: [1, 2, 5, 6, 7, 8], backs: [4, 8, 12] },
          { header: 1, back: 12, body: [1, 2, 5, 6, 9, 10, 11, 12], backs: [4, 8, 12] },
        ],
      };
      const mkState = (x2Lo: number, x2Hi: number): FlowState => {
        const regs: RegVal[] = new Array<RegVal>(32);
        for (let r = 0; r < 32; r++) regs[r] = topVal();
        regs[2] = intVal(x2Lo, x2Hi, null, null);
        return {
          regs,
          lenLo: 0,
          lenHi: 4096,
          lengthRegion: "buf",
          regions: [],
          frame: emptyFrame("mod16_0"),
          flags: null,
          written: noWritten(32),
        };
      };
      const states: FlowState[] = [
        mkState(0, 0), // 0: movz x2, #0
        mkState(0, 3), // 1: cmp x2, #0
        mkState(0, 3), // 2: b.ne
        mkState(0, 0), // 3: movz x2, #1 (before: 0 < 1)
        mkState(1, 1), // 4: b header (back-edge 1)
        mkState(1, 3), // 5: cmp x2, #1
        mkState(1, 3), // 6: b.ne
        mkState(1, 1), // 7: movz x2, #2 (before: 1 < 2)
        mkState(2, 2), // 8: b header (back-edge 2)
        mkState(2, 3), // 9: cmp x2, #2
        mkState(2, 3), // 10: b.ne
        mkState(2, 2), // 11: movz x2, #3 (before: 2 < 3)
        mkState(3, 3), // 12: b header (back-edge 3)
        mkState(3, 3), // 13: mov x0, x2
        mkState(3, 3), // 14: ret
      ];
      const bRes = proveLoopIterationBounds(decConst.insns, perEdgeCfg, states, LEAF_ARM64_PROFILE, null);
      assert.equal(bRes.ok, true, bRes.ok ? "" : `${bRes.code}: ${bRes.message}`);
      if (bRes.ok) {
        assert.equal(bRes.headerBounds.get(1), 3, "3 distinct monotone constant targets must yield update bound 3 (4 header visits), never hardcoded 2");
      }

      // 1c. Security finding (1) negative: non-strict (`before.hi === imm`, allowing self-loop 1 -> 1)
      //     and oscillating multi-back-edge constant assignments MUST fail closed!
      const nonStrictStates = states.slice();
      nonStrictStates[3] = mkState(0, 1); // before `movz x2, #1` can already be 1 -> non-strict!
      const bNonStrict = proveLoopIterationBounds(decConst.insns, perEdgeCfg, nonStrictStates, LEAF_ARM64_PROFILE, null);
      assert.equal(bNonStrict.ok, false, "non-strict constant transition must fail closed");
      assert.equal(bNonStrict.code, "contract-inference-failed");

      // Oscillating multi-back-edge constant loop (`0 -> 2` on back-edge 1, `2 -> 1` on back-edge 2)
      // MUST fail closed in both `proveLoopIterationBounds` and `inferContract`!
      const arm64ConstOsc = wordsToBytes([
        0xd2800002, // 00 (idx 0): movz x2, #0
        0xf100005f, // 04 (idx 1): cmp x2, #0 (header)
        0x54000061, // 08 (idx 2): b.ne +12 (0x14)
        0xd2800042, // 0c (idx 3): movz x2, #2  (0 -> 2, sign +1)
        0x17fffffd, // 10 (idx 4): b -12 (0x04)
        0xf100085f, // 14 (idx 5): cmp x2, #2
        0x54000061, // 18 (idx 6): b.ne +12 (0x24)
        0xd2800022, // 1c (idx 7): movz x2, #1  (2 -> 1, sign -1: oscillates!)
        0x17fffff9, // 20 (idx 8): b -28 (0x04)
        0xaa0203e0, // 24 (idx 9): mov x0, x2
        W_RET,      // 28 (idx 10): ret
      ]);
      const resOscInfer = inferContract(arm64ConstOsc, {
        id: "loop/arm64_const_osc",
        profile: LEAF_ARM64_PROFILE,
      });
      assert.equal(resOscInfer.ok, false, "oscillating constant-transition loop must fail closed");
      assert.equal(resOscInfer.code, "non-monotone-back-edge");

      const decOsc = decodeArm64Leaf(arm64ConstOsc);
      assert.equal(decOsc.ok, true);
      if (decOsc.ok) {
        const oscMap = new Map<number, number>();
        for (let i = 0; i < decOsc.insns.length; i++) oscMap.set(decOsc.insns[i]!.offset, i);
        const builtOsc = buildCfg(decOsc.insns, oscMap, arm64ConstOsc.length);
        assert.equal(builtOsc.ok, true);
        if (builtOsc.ok) {
          const oscCfg: Cfg = {
            ...builtOsc.cfg,
            loops: [
              { header: 1, back: 4, body: [1, 2, 3, 4], backs: [4, 8] },
              { header: 1, back: 8, body: [1, 2, 5, 6, 7, 8], backs: [4, 8] },
            ],
          };
          const oscStates: FlowState[] = [
            mkState(0, 0), mkState(0, 2), mkState(0, 2), mkState(0, 0), mkState(2, 2),
            mkState(1, 2), mkState(1, 2), mkState(2, 2), mkState(1, 1), mkState(1, 1), mkState(1, 1),
          ];
          const bOsc = proveLoopIterationBounds(decOsc.insns, oscCfg, oscStates, LEAF_ARM64_PROFILE, null);
          assert.equal(bOsc.ok, false, "oscillating per-edge constant transitions must fail closed");
          assert.equal(bOsc.code, "contract-inference-failed");
        }
      }
    }
  }

  // 2a. Security finding (2) positive: nested child loop placed BEFORE the parent's exit test!
  //     Outer updates x2 once (0 -> 1, 2 header visits), running inner loop (2 updates / 3 header visits)
  //     on BOTH visits (including the terminating visit before exit), so total visits >= 6
  //     (inferred 2 + 2*3 = 8, NEVER 1 + 1*2 = 3!).
  //     00: d2800002  movz x2, #0
  //     04: d2800043  movz x3, #2        (outer header)
  //     08: f1000463  subs x3, x3, #1    (inner header, runs BEFORE outer exit test!)
  //     0c: 54ffffe1  b.ne -4 (0x08)
  //     10: f100045f  cmp x2, #1         (outer exit test)
  //     14: 54000062  b.hs +12 (0x20)
  //     18: 91000442  add x2, x2, #1
  //     1c: 17fffffa  b -24 (0x04)
  //     20: aa0203e0  mov x0, x2
  //     24: d65f03c0  ret
  const arm64ChildBeforeExit = wordsToBytes([
    0xd2800002,
    0xd2800043,
    0xf1000463,
    0x54ffffe1,
    0xf100045f,
    0x54000062,
    0x91000442,
    0x17fffffa,
    0xaa0203e0,
    W_RET,
  ]);
  const resPreExit = inferContract(arm64ChildBeforeExit, {
    id: "loop/arm64_child_before_exit",
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(resPreExit.ok, true, resPreExit.ok ? "" : `${resPreExit.code}: ${resPreExit.message}`);
  if (resPreExit.ok) {
    assert.equal(resPreExit.contract.termination.kind, "nested_bounded_loop");
    const mi = resPreExit.contract.termination.max_iterations;
    assert.ok(mi !== null && mi.op === "const" && mi.value >= 6, `expected >= 6, got ${JSON.stringify(mi)}`);
    assert.deepEqual(mi, { op: "const", value: 8 });
  }

  // 2b. Security finding (2) negative: 11-deep nested loop where each level executes 7 updates
  //     (8 header visits!) with the child BEFORE the exit test.
  //     Actual inner executions = 8^11 = 8,589,934,592 > MAX_TRACKED (4,294,967,295), whereas
  //     counting only `b = 7` updates gave sum_{k=1..11} 7^k = 2,306,881,200 <= MAX_TRACKED.
  //     Must fail closed with `contract-inference-failed`!
  const arm64DeepPreExit = wordsToBytes([
    0xd2800002, // 00: movz x2, #0
    0xd2800003, // 01: header[0]: movz x3, #0
    0xd2800004, // 02: header[1]: movz x4, #0
    0xd2800005, // 03: header[2]: movz x5, #0
    0xd2800006, // 04: header[3]: movz x6, #0
    0xd2800007, // 05: header[4]: movz x7, #0
    0xd2800008, // 06: header[5]: movz x8, #0
    0xd2800009, // 07: header[6]: movz x9, #0
    0xd280000a, // 08: header[7]: movz x10, #0
    0xd280000b, // 09: header[8]: movz x11, #0
    0xd280000c, // 10: header[9]: movz x12, #0
    0xf1001d9f, 0x54000062, 0x9100058c, 0x17fffffd, // 11..14: loop[10] x12 < 7
    0xf1001d7f, 0x54000062, 0x9100056b, 0x17fffff8, // 15..18: loop[9]  x11 < 7
    0xf1001d5f, 0x54000062, 0x9100054a, 0x17fffff3, // 19..22: loop[8]  x10 < 7
    0xf1001d3f, 0x54000062, 0x91000529, 0x17ffffee, // 23..26: loop[7]  x9  < 7
    0xf1001d1f, 0x54000062, 0x91000508, 0x17ffffe9, // 27..30: loop[6]  x8  < 7
    0xf1001cff, 0x54000062, 0x910004e7, 0x17ffffe4, // 31..34: loop[5]  x7  < 7
    0xf1001cdf, 0x54000062, 0x910004c6, 0x17ffffdf, // 35..38: loop[4]  x6  < 7
    0xf1001cbf, 0x54000062, 0x910004a5, 0x17ffffda, // 39..42: loop[3]  x5  < 7
    0xf1001c9f, 0x54000062, 0x91000484, 0x17ffffd5, // 43..46: loop[2]  x4  < 7
    0xf1001c7f, 0x54000062, 0x91000463, 0x17ffffd0, // 47..50: loop[1]  x3  < 7
    0xf1001c5f, 0x54000062, 0x91000442, 0x17ffffcb, // 51..54: loop[0]  x2  < 7
    0xd2800000, // 55: movz x0, #0
    W_RET,      // 56: ret
  ]);
  const resDeep = inferContract(arm64DeepPreExit, {
    id: "loop/arm64_deep_pre_exit_overflow",
    profile: FUNC_ARM64_V2_PROFILE,
  });
  assert.equal(resDeep.ok, false, "11-deep pre-exit nested loop (8^11 > MAX_TRACKED) must fail closed");
  assert.equal(resDeep.code, "contract-inference-failed");

  // 3. Review comment: AVX-512 routines writing extended vector registers zmm16..zmm31
  //    (both alongside a lower vector register AND standalone) MUST declare xmm16..xmm31 in
  //    `abi.clobbers` of the inferred `zerolang-contract-v2` contract and verify cleanly!
  //    (a) `vpbroadcastb zmm16, xmm7; ret` (writes zmm16, reads lower xmm7)
  const avx512HighAndLow = [0x62, 0xe2, 0x7d, 0x48, 0x78, 0xc7, 0xc3];
  const resAvxMix = inferContract(avx512HighAndLow, {
    id: "avx512/bcast_zmm16",
    profile: AVX512_PROFILE,
  });
  assert.equal(resAvxMix.ok, true, resAvxMix.ok ? "" : `${resAvxMix.code}: ${resAvxMix.message}`);
  if (resAvxMix.ok) {
    assert.equal(resAvxMix.contract.schema, "zerolang-contract-v2");
    assert.equal(resAvxMix.contract.abi.clobbers.includes("xmm16"), true);
  }

  //    (b) `vmovdqu64 zmm16, [rdi]; vpxord zmm16, zmm16, zmm16; ret` (writes ONLY high bank zmm16)
  const avx512HighOnly = [
    0x62, 0xe1, 0xfe, 0x48, 0x6f, 0x07,
    0x62, 0xa1, 0x7d, 0x40, 0xef, 0xc0,
    0xc3,
  ];
  const resAvxHigh = inferContract(avx512HighOnly, {
    id: "avx512/load_zero_zmm16",
    profile: AVX512_PROFILE,
  });
  assert.equal(resAvxHigh.ok, true, resAvxHigh.ok ? "" : `${resAvxHigh.code}: ${resAvxHigh.message}`);
  if (resAvxHigh.ok) {
    assert.equal(resAvxHigh.contract.schema, "zerolang-contract-v2");
    assert.equal(resAvxHigh.contract.abi.clobbers.includes("xmm16"), true);
    const p0 = resAvxHigh.contract.abi.params[0]!;
    assert.equal(p0.kind, "ptr");
    if (p0.kind === "ptr") {
      assert.deepEqual(p0.span_bytes, { op: "const", value: 64 });
    }
  }
});
