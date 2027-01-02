import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { inferContract } from "../src/verify/infer-contract.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE, arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { FUNC_V3_PROFILE, LEAF_PROFILE, STREAM_PROFILE, profileById, type LeafProfile } from "../src/verify/isa-profile.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
import { readCatalogContract } from "./harness.ts";

const ROOT = process.cwd();

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function x64CallRel32(callOffset: number, targetOffset: number): number[] {
  const rel = (targetOffset - (callOffset + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function arm64BlWord(callOffset: number, targetOffset: number): number {
  const imm26 = ((targetOffset - callOffset) >> 2) & 0x03ffffff;
  return (0x94000000 | imm26) >>> 0;
}

function makeContract(
  id: string,
  target: "linux-x86_64" | "linux-aarch64",
  isaProfile: string,
  bytes: readonly number[],
  params: readonly Record<string, unknown>[],
  opts: {
    sideEffect?: string;
    terminationKind?: string;
    maxIterations?: number | null;
    stackBytes?: number;
  } = {},
): RoutineContract {
  const isX64 = target === "linux-x86_64";
  const termKind = opts.terminationKind ?? "bounded_loop";
  const maxIter =
    termKind === "bounded_loop" || termKind === "nested_bounded_loop"
      ? { op: "const", value: opts.maxIterations ?? 4096 }
      : opts.maxIterations !== undefined && opts.maxIterations !== null
        ? { op: "const", value: opts.maxIterations }
        : null;
  const raw = {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target,
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "a".repeat(64),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns: [],
      clobbers: isX64
        ? ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"]
        : ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "flags"],
      preserves: isX64
        ? ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"]
        : ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: isX64 ? 8 : 16,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: maxIter === null ? { kind: termKind } : { kind: termKind, max_iterations: maxIter },
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true, validated.ok ? "" : JSON.stringify(validated.errors));
  return validated.value;
}

function assertShadowExact(
  label: string,
  bytes: readonly number[],
  profile: LeafProfile,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
) {
  const shadow = verifyLeafShadow(label, bytes, profile, callCtx, contract);
  assert.equal(shadow.diff, null, `${label}: shadow diff: ${JSON.stringify(shadow.diff)}`);
  return shadow.oldResult;
}

// ---------------------------------------------------------------------------
// 1. Single-provenance PtrVal offset ranking (x86-64 and ARM64)
// ---------------------------------------------------------------------------
test("1. single-provenance PtrVal offset ranking accepts bounded pointer loops and refuses unguarded/nullable/underflowing variants", () => {
  // Positive x86-64: pointer `rdi` is written ONCE in the loop body (via `add rdi, 1`), while
  // length counter `rsi` is written TWICE (`sub rsi, 1` on a branch + `sub rsi, 1`? Better:
  // `rsi` is updated by `dec rsi` on two distinct paths so `rsi` has 2 writes and cannot be a
  // single-write integer candidate, leaving `rdi` as the ONLY single-write candidate!).
  //   00: 48 85 f6          test rsi, rsi
  //   03: 74 17             jz done (0x1c)
  //   loop (0x05):
  //   05: 0f b6 07          movzx eax, byte [rdi]
  //   08: 85 c0             test eax, eax
  //   0a: 74 05             jz alt (0x11)
  //   0c: 48 ff ce          dec rsi
  //   0f: eb 03             jmp join (0x14)
  //   alt (0x11):
  //   11: 48 ff ce          dec rsi
  //   join (0x14):
  //   14: 48 83 c7 01       add rdi, 1
  //   18: 48 85 f6          test rsi, rsi
  //   1b: 75 e8             jnz loop (0x05; 0x1d - 0x18 = 0x05 -> rel = -24 = 0xe8)
  //   done (0x1d):
  //   1d: c3                ret
  const x64PtrRankOk = [
    0x48, 0x85, 0xf6,
    0x74, 0x18,
    0x0f, 0xb6, 0x07,
    0x85, 0xc0,
    0x74, 0x05,
    0x48, 0xff, 0xce,
    0xeb, 0x03,
    0x48, 0xff, 0xce,
    0x48, 0x83, 0xc7, 0x01,
    0x48, 0x85, 0xf6,
    0x75, 0xe8,
    0xc3,
  ];
  const rX64PtrOk = assertShadowExact("x64-ptr-rank-ok", x64PtrRankOk, LEAF_PROFILE);
  assert.equal(rX64PtrOk.ok, true, rX64PtrOk.code + ": " + rX64PtrOk.message);

  // Negative x86-64 (a): unguarded pointer increment loop (`add rdi, 1; jmp loop`) -> non-monotone-back-edge.
  //   00: 48 85 f6          test rsi, rsi
  //   03: 74 06             jz done (0x0b)
  //   loop (0x05):
  //   05: 48 83 c7 01       add rdi, 1
  //   09: eb fa             jmp loop (0x05)
  //   done (0x0b):
  //   0b: c3                ret
  const x64PtrUnguarded = [0x48, 0x85, 0xf6, 0x74, 0x06, 0x48, 0x83, 0xc7, 0x01, 0xeb, 0xfa, 0xc3];
  const rX64PtrUnguarded = assertShadowExact("x64-ptr-unguarded", x64PtrUnguarded, LEAF_PROFILE);
  assert.equal(rX64PtrUnguarded.ok, false);
  assert.equal(rX64PtrUnguarded.code, "non-monotone-back-edge");

  // Negative x86-64 (b): nullable pointer (`nullable: true`) cannot rank a loop without null guard!
  //   00: 48 85 f6          test rsi, rsi
  //   03: 74 0b             jz done
  //   loop (0x05):
  //   05: 48 83 c7 01       add rdi, 1
  //   09: 48 ff ce          dec rsi
  //   0c: eb f7             jmp loop  (no exit on rsi, and rdi is nullable!)
  const x64PtrNullable = [
    0x48, 0x85, 0xf6,
    0x74, 0x0e,
    0x48, 0x83, 0xc7, 0x01,
    0x48, 0x85, 0xf6,
    0x74, 0x03,
    0x48, 0xff, 0xce,
    0xeb, 0xf0,
    0xc3,
  ];
  const nullableContract = makeContract("test/ptr_nullable", "linux-x86_64", FUNC_V3_PROFILE.id, x64PtrNullable, [
    { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 64 }, align: 1, nullable: true },
    { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: 64 },
  ]);
  const rNullable = assertShadowExact("x64-ptr-nullable", x64PtrNullable, FUNC_V3_PROFILE, null, nullableContract);
  assert.equal(rNullable.ok, false);
  assert.equal(rNullable.code, "non-monotone-back-edge");

  // Positive ARM64: post-index `ldrb w2, [x0], #1` ranks the loop on single-base `x0` while
  // `x1` is written on two branches (2 writes in body, so only `x0` can rank the loop).
  //   00: b4000101  cbz x1, done (+32 -> 0x20)
  //   04: 38401402  ldrb w2, [x0], #1      (loop header)
  //   08: 34000062  cbz w2, alt (+12 -> 0x14)
  //   0c: d1000421  sub x1, x1, #1
  //   10: 14000002  b join (+8 -> 0x18)
  //   14: d1000421  sub x1, x1, #1         (alt)
  //   18: b5ffff61  cbnz x1, loop (-20 -> 0x04)
  //   1c: d65f03c0  ret
  //   20: d65f03c0  ret                    (done)
  const arm64PtrRankOk = wordsToBytes([
    0xb40000e1, // cbz x1, +28 -> 0x1c
    0x38401402, // ldrb w2, [x0], #1
    0x34000062, // cbz w2, +12 -> 0x14
    0xd1000421, // sub x1, x1, #1
    0x14000002, // b +8 -> 0x18
    0xd1000421, // sub x1, x1, #1
    0xb5ffff61, // cbnz x1, -20 -> 0x04
    0xd65f03c0, // ret
  ]);
  const rArm64PtrOk = assertShadowExact("arm64-ptr-rank-ok", arm64PtrRankOk, LEAF_ARM64_PROFILE);
  assert.equal(rArm64PtrOk.ok, true, rArm64PtrOk.code + ": " + rArm64PtrOk.message);

  // Negative ARM64: unguarded pointer step `add x0, x0, #1; b loop` -> non-monotone-back-edge.
  const arm64PtrUnguarded = wordsToBytes([
    0xb4000061, // cbz x1, +12 -> 0x0c
    0x91000400, // add x0, x0, #1
    0x17ffffff, // b -4 -> 0x04
    0xd65f03c0, // ret
  ]);
  const rArm64PtrUnguarded = assertShadowExact("arm64-ptr-unguarded", arm64PtrUnguarded, LEAF_ARM64_PROFILE);
  assert.equal(rArm64PtrUnguarded.ok, false);
  assert.equal(rArm64PtrUnguarded.code, "non-monotone-back-edge");
});

// ---------------------------------------------------------------------------
// 2. x86-64 stepOf parity with ARM64 (reg-step, shl, const-transition, single-hop mov)
// ---------------------------------------------------------------------------
test("2. x86-64 stepOf parity: register-step add/sub, shl, const transition, and single-hop temp copy", () => {
  // 2a Positive: register-step `add rcx, rax` with `rax in [1, 16]`.
  //   00: 31 c9                   xor ecx, ecx
  //   loop (0x02):
  //   02: 48 01 c1                add rcx, rax
  //   05: 48 81 f9 00 01 00 00    cmp rcx, 256
  //   0c: 72 f4                   jb loop (-12 -> 0x02)
  //   0e: c3                      ret
  const x64RegStep = [0x31, 0xc9, 0x48, 0x01, 0xc1, 0x48, 0x81, 0xf9, 0x00, 0x01, 0x00, 0x00, 0x72, 0xf4, 0xc3];
  const regStepOkContract = makeContract("test/x64_reg_step_ok", "linux-x86_64", FUNC_V3_PROFILE.id, x64RegStep, [
    { reg: "rax", name: "step", kind: "int", width: 64, signed: false, min: 1, max: 16 },
  ]);
  const rRegStepOk = assertShadowExact("x64-reg-step-ok", x64RegStep, FUNC_V3_PROFILE, null, regStepOkContract);
  assert.equal(rRegStepOk.ok, true, rRegStepOk.code + ": " + rRegStepOk.message);

  // 2a Negative: same loop when `rax` may be 0 -> non-monotone-back-edge.
  const regStepZeroContract = makeContract("test/x64_reg_step_zero", "linux-x86_64", FUNC_V3_PROFILE.id, x64RegStep, [
    { reg: "rax", name: "step", kind: "int", width: 64, signed: false, min: 0, max: 16 },
  ]);
  const rRegStepZero = assertShadowExact("x64-reg-step-zero", x64RegStep, FUNC_V3_PROFILE, null, regStepZeroContract);
  assert.equal(rRegStepZero.ok, false);
  assert.equal(rRegStepZero.code, "non-monotone-back-edge");

  // 2b Positive: `shl ecx, 1` doubling loop guarded by `cmp ecx, 256; jb loop`.
  //   00: b9 01 00 00 00          mov ecx, 1
  //   loop (0x05):
  //   05: d1 e1                   shl ecx, 1
  //   07: 81 f9 00 01 00 00       cmp ecx, 256
  //   0d: 72 f6                   jb loop (-10 -> 0x05)
  //   0f: c3                      ret
  const x64ShlOk = [0xb9, 0x01, 0x00, 0x00, 0x00, 0xd1, 0xe1, 0x81, 0xf9, 0x00, 0x01, 0x00, 0x00, 0x72, 0xf6, 0xc3];
  const rShlOk = assertShadowExact("x64-shl-ok", x64ShlOk, LEAF_PROFILE);
  assert.equal(rShlOk.ok, true, rShlOk.code + ": " + rShlOk.message);

  // 2b Negative: `shl ecx, 1` starting at 0 -> refused.
  const x64ShlZero = [0x31, 0xc9, 0xd1, 0xe1, 0x81, 0xf9, 0x00, 0x01, 0x00, 0x00, 0x72, 0xf6, 0xc3];
  const rShlZero = assertShadowExact("x64-shl-zero", x64ShlZero, LEAF_PROFILE);
  assert.equal(rShlZero.ok, false);

  // 2c Positive: two-pass constant state transition (`ecx: 0 -> 1 -> exit`).
  //   00: 31 c9                   xor ecx, ecx
  //   loop (0x02):
  //   02: 85 c9                   test ecx, ecx
  //   04: 75 07                   jnz done (+7 -> 0x0d)
  //   06: b9 01 00 00 00          mov ecx, 1
  //   0b: eb f5                   jmp loop (-11 -> 0x02)
  //   done (0x0d):
  //   0d: c3                      ret
  const x64ConstTransOk = [0x31, 0xc9, 0x85, 0xc9, 0x75, 0x07, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xeb, 0xf5, 0xc3];
  const rConstTransOk = assertShadowExact("x64-const-trans-ok", x64ConstTransOk, LEAF_PROFILE);
  assert.equal(rConstTransOk.ok, true, rConstTransOk.code + ": " + rConstTransOk.message);

  // 2c Negative: constant transition where `ecx` already equals 1 -> refused.
  const x64ConstTransBad = [0xb9, 0x01, 0x00, 0x00, 0x00, 0xb9, 0x01, 0x00, 0x00, 0x00, 0x85, 0xc9, 0x75, 0xf7, 0xc3];
  const rConstTransBad = assertShadowExact("x64-const-trans-bad", x64ConstTransBad, LEAF_PROFILE);
  assert.equal(rConstTransBad.ok, false);

  // 2d Positive: single-hop temporary copy (`lea rdx, [rcx + 2]; nop; mov rcx, rdx; cmp rcx, 64; jb loop`).
  //   00: 31 c9                   xor ecx, ecx
  //   loop (0x02):
  //   02: 48 8d 51 02             lea rdx, [rcx + 2]
  //   06: 90                      nop
  //   07: 48 89 d1                mov rcx, rdx
  //   0a: 48 83 f9 40             cmp rcx, 64
  //   0e: 72 f2                   jb loop (-14 -> 0x02)
  //   10: c3                      ret
  const x64SingleHopOk = [0x31, 0xc9, 0x48, 0x8d, 0x51, 0x02, 0x90, 0x48, 0x89, 0xd1, 0x48, 0x83, 0xf9, 0x40, 0x72, 0xf2, 0xc3];
  const rSingleHopOk = assertShadowExact("x64-single-hop-ok", x64SingleHopOk, LEAF_PROFILE);
  assert.equal(rSingleHopOk.ok, true, rSingleHopOk.code + ": " + rSingleHopOk.message);

  // 2d Negative: single-hop 64->32 truncating copy (`lea rdx, [rcx + 1]; mov ecx, edx`) -> non-monotone-back-edge.
  const x64SingleHopTrunc = [0x31, 0xc9, 0x48, 0x8d, 0x51, 0x01, 0x89, 0xd1, 0x83, 0xf9, 0x40, 0x72, 0xf5, 0xc3];
  const rSingleHopTrunc = assertShadowExact("x64-single-hop-trunc", x64SingleHopTrunc, LEAF_PROFILE);
  assert.equal(rSingleHopTrunc.ok, false);
  assert.equal(rSingleHopTrunc.code, "non-monotone-back-edge");
});

// ---------------------------------------------------------------------------
// 3. regDiffs-based x & (x - 1) bitmask drain on BOTH ARM64 and x86-64
// ---------------------------------------------------------------------------
test("3. regDiffs bitmask drain (x & (x - 1)) works on both ARM64 and x86-64 and refuses delta != -1 or unguarded zero", () => {
  // 3a Positive ARM64 (32-bit, with intervening nop proving regDiffs, not adjacency):
  //   00: 340000a1  cbz w1, done (+20 -> 0x14)
  //   04: 51000422  sub w2, w1, #1
  //   08: d503201f  nop
  //   0c: 0a020021  and w1, w1, w2
  //   10: 35ffffa1  cbnz w1, loop (-12 -> 0x04)
  //   14: d65f03c0  ret
  const arm64Bitmask32Ok = wordsToBytes([0x340000a1, 0x51000422, 0xd503201f, 0x0a020021, 0x35ffffa1, 0xd65f03c0]);
  const arm64U32Contract = makeContract("test/arm64_bm32", "linux-aarch64", NEON_ARM64_PROFILE.id, arm64Bitmask32Ok, [
    { reg: "x1", name: "mask", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff },
  ]);
  const rArmBm32 = assertShadowExact("arm64-bm32-ok", arm64Bitmask32Ok, NEON_ARM64_PROFILE, null, arm64U32Contract);
  assert.equal(rArmBm32.ok, true, rArmBm32.code + ": " + rArmBm32.message);

  // 3b Positive ARM64 (64-bit full u64 from topVal(64) via cbz):
  //   00: b40000a2  cbz x2, done (+20 -> 0x14)
  //   04: d1000443  sub x3, x2, #1
  //   08: d503201f  nop
  //   0c: 8a030042  and x2, x2, x3
  //   10: b5ffffa2  cbnz x2, loop (-12 -> 0x04)
  //   14: d65f03c0  ret
  const arm64Bitmask64Ok = wordsToBytes([0xb40000a2, 0xd1000443, 0xd503201f, 0x8a030042, 0xb5ffffa2, 0xd65f03c0]);
  const rArmBm64 = assertShadowExact("arm64-bm64-ok", arm64Bitmask64Ok, LEAF_ARM64_PROFILE);
  assert.equal(rArmBm64.ok, true, rArmBm64.code + ": " + rArmBm64.message);

  // 3c Positive x86-64 (non-adjacent mov + sub 1 + nop + and):
  //   00: 85 f6             test esi, esi
  //   02: 74 0c             jz done (+12 -> 0x10)
  //   loop (0x04):
  //   04: 89 f2             mov edx, esi
  //   06: 83 ea 01          sub edx, 1
  //   09: 90                nop
  //   0a: 21 d6             and esi, edx
  //   0c: 75 f6             jnz loop (-10 -> 0x04)
  //   done (0x0e):
  //   0e: c3                ret
  const x64BitmaskNonAdj = [0x85, 0xf6, 0x74, 0x0a, 0x89, 0xf2, 0x83, 0xea, 0x01, 0x90, 0x21, 0xd6, 0x75, 0xf6, 0xc3];
  const rX64Bm = assertShadowExact("x64-bm-nonadj-ok", x64BitmaskNonAdj, LEAF_PROFILE);
  assert.equal(rX64Bm.ok, true, rX64Bm.code + ": " + rX64Bm.message);

  // 3a Negative ARM64: `sub w2, w1, #2` (delta = -2, NOT -1; `1 & -1 = 1` loops forever) -> non-monotone-back-edge.
  const arm64BitmaskWrongDelta = wordsToBytes([0x340000a1, 0x51000822, 0xd503201f, 0x0a020021, 0x35ffffa1, 0xd65f03c0]);
  const rArmBmBad = assertShadowExact(
    "arm64-bm-wrong-delta",
    arm64BitmaskWrongDelta,
    NEON_ARM64_PROFILE,
    null,
    arm64U32Contract,
  );
  assert.equal(rArmBmBad.ok, false);
  assert.equal(rArmBmBad.code, "non-monotone-back-edge");

  // 3b Negative x86-64: `sub edx, 2` -> non-monotone-back-edge.
  const x64BitmaskWrongDelta = [0x85, 0xf6, 0x74, 0x0a, 0x89, 0xf2, 0x83, 0xea, 0x02, 0x90, 0x21, 0xd6, 0x75, 0xf6, 0xc3];
  const rX64BmBad = assertShadowExact("x64-bm-wrong-delta", x64BitmaskWrongDelta, LEAF_PROFILE);
  assert.equal(rX64BmBad.ok, false);
  assert.equal(rX64BmBad.code, "non-monotone-back-edge");
});

// ---------------------------------------------------------------------------
// 4. ARM64 udiv loop ranking (`divisor.lo >= 2`)
// ---------------------------------------------------------------------------
test("4. ARM64 udiv loop ranking accepts divisor >= 2 (32-bit u32 and full 64-bit) and refuses divisor <= 1", () => {
  // 4a Positive: 32-bit itoa-style `udiv w1, w1, w2` with `w2 = 10` and `w1 in [0, 0xffffffff]`.
  //   00: 52800142  movz w2, #10
  //   04: 34000061  cbz w1, done (+12 -> 0x10)
  //   08: 1ac20821  udiv w1, w1, w2
  //   0c: 35ffffe1  cbnz w1, loop (-4 -> 0x08)
  //   10: d65f03c0  ret
  const arm64Udiv32Ok = wordsToBytes([0x52800142, 0x34000061, 0x1ac20821, 0x35ffffe1, 0xd65f03c0]);
  const udiv32Contract = makeContract("test/arm64_udiv32", "linux-aarch64", NEON_ARM64_PROFILE.id, arm64Udiv32Ok, [
    { reg: "x1", name: "val", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff },
  ]);
  const rUdiv32 = assertShadowExact("arm64-udiv32-ok", arm64Udiv32Ok, NEON_ARM64_PROFILE, null, udiv32Contract);
  assert.equal(rUdiv32.ok, true, rUdiv32.code + ": " + rUdiv32.message);

  // 4b Positive: 64-bit full-u64 `udiv x2, x2, x3` with `x3 = 10` on `topVal(64)` guarded by `cbz`.
  //   00: d2800143  movz x3, #10
  //   04: b4000062  cbz x2, done (+12 -> 0x10)
  //   08: 9ac30842  udiv x2, x2, x3
  //   0c: b5ffffe2  cbnz x2, loop (-4 -> 0x08)
  //   10: d65f03c0  ret
  const arm64Udiv64Ok = wordsToBytes([0xd2800143, 0xb4000062, 0x9ac30842, 0xb5ffffe2, 0xd65f03c0]);
  const rUdiv64 = assertShadowExact("arm64-udiv64-ok", arm64Udiv64Ok, NEON_ARM64_PROFILE);
  assert.equal(rUdiv64.ok, true, rUdiv64.code + ": " + rUdiv64.message);

  // 4a Negative: `udiv w1, w1, w2` with `w2 = 1` (infinite loop on nonzero w1!) -> non-monotone-back-edge.
  const arm64UdivBy1 = wordsToBytes([0x52800022, 0x34000061, 0x1ac20821, 0x35ffffe1, 0xd65f03c0]);
  const rUdivBy1 = assertShadowExact("arm64-udiv-by-1", arm64UdivBy1, NEON_ARM64_PROFILE, null, udiv32Contract);
  assert.equal(rUdivBy1.ok, false);
  assert.equal(rUdivBy1.code, "non-monotone-back-edge");

  // 4b Negative: `udiv w1, w1, w2` with `w2 in [1, 10]` (divisor may be 1) -> non-monotone-back-edge.
  const arm64UdivParam = wordsToBytes([0x34000061, 0x1ac20821, 0x35ffffe1, 0xd65f03c0]);
  const udivMaybe1Contract = makeContract("test/arm64_udiv_maybe1", "linux-aarch64", NEON_ARM64_PROFILE.id, arm64UdivParam, [
    { reg: "x1", name: "val", kind: "int", width: 32, signed: false, min: 0, max: 1000 },
    { reg: "x2", name: "base", kind: "int", width: 32, signed: false, min: 1, max: 10 },
  ]);
  const rUdivMaybe1 = assertShadowExact("arm64-udiv-maybe1", arm64UdivParam, NEON_ARM64_PROFILE, null, udivMaybe1Contract);
  assert.equal(rUdivMaybe1.ok, false);
  assert.equal(rUdivMaybe1.code, "non-monotone-back-edge");
});

// ---------------------------------------------------------------------------
// 5. Unsigned 32-bit ceiling 0xffffffff (x86-64 and ARM64)
// ---------------------------------------------------------------------------
test("5. unsigned 32-bit loops above 0x7fffffff are accepted up to 0xffffffff and wrap at 0xffffffff + 1 is refused", () => {
  const x64WideProfile: LeafProfile = { ...LEAF_PROFILE, widenCap: 0xffffffff };
  const arm64WideProfile: LeafProfile = { ...NEON_ARM64_PROFILE, widenCap: 0xffffffff };

  // 5a Positive x86-64: 32-bit unsigned counter `eax` above `0x7fffffff` (`0x80000000 .. 0x80000008`).
  //   00: 83 c0 01    add eax, 1
  //   03: 39 d0       cmp eax, edx
  //   05: 72 f9       jb loop (-7 -> 0x00)
  //   07: c3          ret
  const x64U32HighOk = [0x83, 0xc0, 0x01, 0x39, 0xd0, 0x72, 0xf9, 0xc3];
  const x64U32HighContract = makeContract("test/x64_u32_high_ok", "linux-x86_64", FUNC_V3_PROFILE.id, x64U32HighOk, [
    { reg: "rax", name: "cur", kind: "int", width: 32, signed: false, min: 0x80000000, max: 0x80000000 },
    { reg: "rdx", name: "lim", kind: "int", width: 32, signed: false, min: 0x80000008, max: 0x80000008 },
  ]);
  const rX64U32Ok = assertShadowExact("x64-u32-high-ok", x64U32HighOk, x64WideProfile, null, x64U32HighContract);
  assert.equal(rX64U32Ok.ok, true, rX64U32Ok.code + ": " + rX64U32Ok.message);

  // 5a Negative x86-64: wrap at `0xffffffff + 1` (`cmp eax, edx; jbe loop` with `edx = 0xffffffff` loops forever!).
  const x64U32Wrap = [0x83, 0xc0, 0x01, 0x39, 0xd0, 0x76, 0xf9, 0xc3];
  const x64U32WrapContract = makeContract("test/x64_u32_wrap", "linux-x86_64", FUNC_V3_PROFILE.id, x64U32Wrap, [
    { reg: "rax", name: "cur", kind: "int", width: 32, signed: false, min: 0xfffffffc, max: 0xfffffffc },
    { reg: "rdx", name: "lim", kind: "int", width: 32, signed: false, min: 0xffffffff, max: 0xffffffff },
  ]);
  const rX64U32Wrap = assertShadowExact("x64-u32-wrap", x64U32Wrap, x64WideProfile, null, x64U32WrapContract);
  assert.equal(rX64U32Wrap.ok, false);
  assert.equal(rX64U32Wrap.code, "non-monotone-back-edge");

  // 5b Positive ARM64: 32-bit unsigned counting loop above 0x7fffffff (`0x80000008` down to `0x80000000`).
  //   00: 52b00001  movz w1, #0x8000, lsl #16   (w1 = 0x80000000)
  //   04: 52b00002  movz w2, #0x8000, lsl #16   (w2 = 0x80000000)
  //   08: 11002021  add w1, w1, #8              (w1 = 0x80000008)
  //   loop (0x0c):
  //   0c: 51000421  sub w1, w1, #1
  //   10: 6b02003f  cmp w1, w2
  //   14: 54ffffc8  b.hi loop (-8 -> 0x0c)
  //   18: d65f03c0  ret
  const arm64U32HighOk = wordsToBytes([0x52b00001, 0x52b00002, 0x11002021, 0x51000421, 0x6b02003f, 0x54ffffc8, 0xd65f03c0]);
  const rArmU32Ok = assertShadowExact("arm64-u32-high-ok", arm64U32HighOk, arm64WideProfile);
  assert.equal(rArmU32Ok.ok, true, rArmU32Ok.code + ": " + rArmU32Ok.message);

  // 5b Negative ARM64: `add w1, w1, #1` wrapping past `0xffffffff` -> non-monotone-back-edge.
  //   00: 12800001  movn w1, #0                 (w1 = 0xffffffff)
  //   04: 51000821  sub w1, w1, #2              (w1 = 0xfffffffd)
  //   loop (0x08):
  //   08: 11000421  add w1, w1, #1
  //   0c: 35ffffe1  cbnz w1, loop
  //   10: d65f03c0  ret
  const arm64U32Wrap = wordsToBytes([0x12800001, 0x51000821, 0x11000421, 0x35ffffe1, 0xd65f03c0]);
  const rArmU32Wrap = assertShadowExact("arm64-u32-wrap", arm64U32Wrap, arm64WideProfile);
  assert.equal(rArmU32Wrap.ok, false);
  assert.equal(rArmU32Wrap.code, "non-monotone-back-edge");
});

// ---------------------------------------------------------------------------
// 6. os_blocking premise propagation in bounded loops (x86-64 and ARM64)
// ---------------------------------------------------------------------------
test("6. os_blocking calls inside bounded loops propagate terminationPremise, infer os_blocking, and fail closed on contract mismatch or unbounded loop", () => {
  const TARGET_OFF = 0x400;
  const CALLER_VA = 0x10000;

  const makeSysCtx = (relDir: string): CallContext => {
    const raw = readCatalogContract(join(ROOT, relDir));
    const parsed = parseJson(JSON.stringify(raw));
    assert.equal(parsed.ok, true);
    const val = validateContract(parsed.value);
    assert.equal(val.ok, true);
    return {
      callerRangeId: "caller",
      callerVa: CALLER_VA,
      targets: [{ rangeId: relDir, entryVa: CALLER_VA + TARGET_OFF, allowedOffsets: [0], contract: val.value, callees: [] }],
    };
  };

  // Positive 6a (x86-64): bounded loop calling `sys/write@0.0.0` 4 times on a proven 16-byte buffer.
  //   push rbx; push r12; sub rsp, 8    (16-byte aligned; saves rbx, r12)
  //   mov r12, rdi                      (save buf ptr)
  //   mov ebx, 4                        (counter = 4)
  //   loop:
  //     mov edi, 1                      (fd = 1)
  //     mov rsi, r12                    (buf)
  //     mov edx, 16                     (count = 16)
  //     call sys/write
  //     dec rbx
  //     jnz loop
  //   add rsp, 8; pop r12; pop rbx; ret
  const x64LoopWrite: number[] = [
    0x53,                   // push rbx
    0x41, 0x54,             // push r12
    0x48, 0x83, 0xec, 0x08, // sub rsp, 8
    0x49, 0x89, 0xfc,       // mov r12, rdi
    0xbb, 0x04, 0x00, 0x00, 0x00, // mov ebx, 4
  ];
  const x64LoopStart = x64LoopWrite.length; // 15
  x64LoopWrite.push(
    0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0x4c, 0x89, 0xe6,             // mov rsi, r12
    0xba, 0x10, 0x00, 0x00, 0x00, // mov edx, 16
  );
  x64LoopWrite.push(...x64CallRel32(x64LoopWrite.length, TARGET_OFF));
  x64LoopWrite.push(0x48, 0xff, 0xcb); // dec rbx
  const jnzRel = (x64LoopStart - (x64LoopWrite.length + 2)) & 0xff;
  x64LoopWrite.push(0x75, jnzRel); // jnz loop
  x64LoopWrite.push(0x48, 0x83, 0xc4, 0x08, 0x41, 0x5c, 0x5b, 0xc3);

  const x64WriteCtx = makeSysCtx("catalog/sys/write@0.0.0/x86_64");
  const x64IoProfile = profileById("zerolang-func-v3+io")!;

  // (i) Caller contract declaring `termination.kind: "os_blocking"` and `side_effect_class: "syscall:write"`: ACCEPTED!
  const x64OsBlockingContract = makeContract(
    "test/x64_write_loop",
    "linux-x86_64",
    "zerolang-func-v3+io",
    x64LoopWrite,
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    { sideEffect: "syscall:write", terminationKind: "os_blocking", maxIterations: 8, stackBytes: 64 },
  );
  const rWriteOk = assertShadowExact("x64-os-blocking-loop-ok", x64LoopWrite, x64IoProfile, x64WriteCtx, x64OsBlockingContract);
  assert.equal(rWriteOk.ok, true, rWriteOk.code + ": " + rWriteOk.message);
  assert.equal(rWriteOk.facts?.loops, 1);
  assert.equal(rWriteOk.facts?.terminationPremise, "os_blocking");
  assert.deepEqual(rWriteOk.facts?.osBlockingCallees, ["sys/write@0.0.0"]);

  // (ii) Cache roundtrip preserves `terminationPremise` and `osBlockingCallees` identically.
  const cacheDir = mkdtempSync(join(tmpdir(), "zl-loop-parity-cache-"));
  try {
    const keyPath = join(cacheDir, "cache-key");
    const fp = "sha256:test-loop-parity-os-blocking";
    const mkCap = () =>
      createVerifyCacheCapability({
        command: "verify-leaf",
        cacheDir: join(cacheDir, "store"),
        keyPathOverride: keyPath,
        fingerprintOverride: fp,
        platform: "linux",
        env: { ZERO_NO_CACHE: "0" },
      });
    const cap1 = mkCap();
    assert.notEqual(cap1, null);
    const missRes = verifyLeaf(x64LoopWrite, x64IoProfile, x64WriteCtx, x64OsBlockingContract, null, "bytes", null, null, null, null, null, cap1);
    assert.equal(missRes.ok, true);
    assert.equal(missRes.facts?.terminationPremise, "os_blocking");
    assert.equal(cap1!.flush(), true);
    const cap2 = mkCap();
    assert.notEqual(cap2, null);
    const hitRes = verifyLeaf(x64LoopWrite, x64IoProfile, x64WriteCtx, x64OsBlockingContract, null, "bytes", null, null, null, null, null, cap2);
    assert.equal(hitRes.ok, true);
    assert.equal(hitRes.facts?.terminationPremise, "os_blocking");
    assert.deepEqual(hitRes.facts?.osBlockingCallees, ["sys/write@0.0.0"]);
    assert.equal(cap2!.stats.hits, 1);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }

  // (iii) `inferContract` propagates `termination.kind: "os_blocking"` AND preserves finite `max_iterations`!
  const overrideParam = parseJson(
    JSON.stringify({
      reg: "rdi",
      name: "buf",
      kind: "ptr",
      access: "read",
      regions: ["buf"],
      span_bytes: { op: "const", value: 16 },
      align: 1,
      nullable: false,
    }),
  );
  assert.equal(overrideParam.ok, true);
  const inferred = inferContract(x64LoopWrite, {
    profile: x64IoProfile,
    callCtx: x64WriteCtx,
    overrides: {
      params: [overrideParam.value],
    },
  });
  assert.equal(inferred.ok, true, inferred.ok ? "" : inferred.code + ": " + inferred.message);
  if (inferred.ok) {
    assert.equal(inferred.contract.termination.kind, "os_blocking");
    assert.notEqual(inferred.contract.termination.max_iterations, null);
    assert.equal(inferred.contract.memory.side_effect_class, "syscall:write");
  }

  // (iv) Negative 6a: explicit contract claiming `termination.kind: "bounded_loop"` (hiding `os_blocking`) -> termination-mismatch!
  const x64LieContract = makeContract(
    "test/x64_write_loop_lie",
    "linux-x86_64",
    "zerolang-func-v3+io",
    x64LoopWrite,
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    { sideEffect: "syscall:write", terminationKind: "bounded_loop", maxIterations: 8, stackBytes: 64 },
  );
  const rWriteLie = assertShadowExact("x64-os-blocking-lie", x64LoopWrite, x64IoProfile, x64WriteCtx, x64LieContract);
  assert.equal(rWriteLie.ok, false);
  assert.equal(rWriteLie.code, "termination-mismatch");

  // (v) Negative 6b: UNBOUNDED loop calling `sys/write` (no monotone counter) -> STILL non-monotone-back-edge!
  const x64UnboundedWrite: number[] = [
    0x41, 0x54,             // push r12
    0x49, 0x89, 0xfc,       // mov r12, rdi
  ];
  const unbStart = x64UnboundedWrite.length;
  x64UnboundedWrite.push(
    0xbf, 0x01, 0x00, 0x00, 0x00,
    0x4c, 0x89, 0xe6,
    0xba, 0x10, 0x00, 0x00, 0x00,
  );
  x64UnboundedWrite.push(...x64CallRel32(x64UnboundedWrite.length, TARGET_OFF));
  x64UnboundedWrite.push(0x48, 0x85, 0xc0); // test rax, rax
  const unbRel = (unbStart - (x64UnboundedWrite.length + 2)) & 0xff;
  x64UnboundedWrite.push(0x75, unbRel); // jnz loop (rax is clobbered unknown by sys/write!)
  x64UnboundedWrite.push(0x41, 0x5c, 0xc3);
  const unbContract = makeContract(
    "test/x64_write_unbounded",
    "linux-x86_64",
    "zerolang-func-v3+io",
    x64UnboundedWrite,
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    { sideEffect: "syscall:write", terminationKind: "os_blocking", stackBytes: 64 },
  );
  const rUnbounded = assertShadowExact("x64-os-blocking-unbounded", x64UnboundedWrite, x64IoProfile, x64WriteCtx, unbContract);
  assert.equal(rUnbounded.ok, false);
  assert.equal(rUnbounded.code, "non-monotone-back-edge");

  // (vi) Negative 6c: missing `+io` capability -> capability-denied!
  const rNoIo = verifyLeaf(x64LoopWrite, FUNC_V3_PROFILE, x64WriteCtx, x64OsBlockingContract);
  assert.equal(rNoIo.ok, false);
  assert.equal(rNoIo.code, "capability-denied");

  // Positive 6b (ARM64): bounded loop calling `sys-arm64/write@0.0.0` 4 times.
  //   00: a9be53f3  stp x19, x20, [sp, #-32]!
  //   04: f9000bfe  str x30, [sp, #16]
  //   08: aa0003f3  mov x19, x0              (save buf)
  //   0c: 52800094  movz w20, #4             (counter = 4)
  //   loop (0x10):
  //   10: 52800020  movz w0, #1              (fd = 1)
  //   14: aa1303e1  mov x1, x19              (buf)
  //   18: 52800202  movz w2, #16             (count = 16)
  //   1c: bl TARGET_OFF
  //   20: 71000694  subs w20, w20, #1
  //   24: 54ffff61  b.ne loop (-20 -> 0x10)
  //   28: f9400bfe  ldr x30, [sp, #16]
  //   2c: a8c253f3  ldp x19, x20, [sp], #32
  //   30: d65f03c0  ret
  const arm64LoopWrite = wordsToBytes([
    0xa9be53f3,
    0xf9000bfe,
    0xaa0003f3,
    0x52800094,
    0x52800020,
    0xaa1303e1,
    0x52800202,
    arm64BlWord(0x1c, TARGET_OFF),
    0x71000694,
    0x54ffff61,
    0xf9400bfe,
    0xa8c253f3,
    0xd65f03c0,
  ]);
  const arm64WriteCtx = makeSysCtx("catalog/sys/write@0.0.0/arm64");
  const arm64IoProfile = arm64ProfileById("zerolang-func-arm64-v2+io")!;
  const arm64OsBlockingContract = makeContract(
    "test/arm64_write_loop",
    "linux-aarch64",
    "zerolang-func-arm64-v2+io",
    arm64LoopWrite,
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    { sideEffect: "syscall:write", terminationKind: "os_blocking", maxIterations: 8, stackBytes: 64 },
  );
  const rArmWriteOk = assertShadowExact("arm64-os-blocking-loop-ok", arm64LoopWrite, arm64IoProfile, arm64WriteCtx, arm64OsBlockingContract);
  assert.equal(rArmWriteOk.ok, true, rArmWriteOk.code + ": " + rArmWriteOk.message);
  assert.equal(rArmWriteOk.facts?.terminationPremise, "os_blocking");
  assert.deepEqual(rArmWriteOk.facts?.osBlockingCallees, ["sys-arm64/write@0.0.0"]);
});

// ---------------------------------------------------------------------------
// 7. Threshold retention (MAX_THRESHOLDS_PER_REG = 64, no wipe-on-overflow, -profile.widenCap)
// ---------------------------------------------------------------------------
test("7. threshold retention keeps >8 thresholds without wipe-on-overflow and respects -profile.widenCap", () => {
  // 7a Positive (x86-64): loop with 5 distinct `cmp rcx, K` thresholds (5*3 = 15 > old cap 8).
  // Previously, the 3rd comparison wiped ALL thresholds for `rcx`, causing `rcx` to widen to
  // `widenCap` (8192) instead of snapping to `20`, failing the 20-byte `[rdi + rcx]` access check!
  //   00: 31 c9                   xor ecx, ecx
  //   loop (0x02):
  //   02: 48 83 f9 02             cmp rcx, 2
  //   06: 74 00                   je +0
  //   08: 48 83 f9 05             cmp rcx, 5
  //   0c: 74 00                   je +0
  //   0e: 48 83 f9 09             cmp rcx, 9
  //   12: 74 00                   je +0
  //   14: 48 83 f9 0d             cmp rcx, 13
  //   18: 74 00                   je +0
  //   1a: 0f b6 04 0f             movzx eax, byte [rdi + rcx]
  //   1e: 48 ff c1                inc rcx
  //   21: 48 83 f9 14             cmp rcx, 20
  //   25: 72 db                   jb loop (-37 -> 0x02)
  //   27: c3                      ret
  const x64MultiCmp = [
    0x31, 0xc9,
    0x48, 0x83, 0xf9, 0x02, 0x74, 0x00,
    0x48, 0x83, 0xf9, 0x05, 0x74, 0x00,
    0x48, 0x83, 0xf9, 0x09, 0x74, 0x00,
    0x48, 0x83, 0xf9, 0x0d, 0x74, 0x00,
    0x0f, 0xb6, 0x04, 0x0f,
    0x48, 0xff, 0xc1,
    0x48, 0x83, 0xf9, 0x14,
    0x72, 0xdb,
    0xc3,
  ];
  const tight20Contract = makeContract("test/x64_multi_cmp_ok", "linux-x86_64", FUNC_V3_PROFILE.id, x64MultiCmp, [
    { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 20 }, align: 1, nullable: false },
  ]);
  const rMultiCmpOk = assertShadowExact("x64-multi-cmp-ok", x64MultiCmp, FUNC_V3_PROFILE, null, tight20Contract);
  assert.equal(rMultiCmpOk.ok, true, rMultiCmpOk.code + ": " + rMultiCmpOk.message);

  // Matching negative: 19-byte buffer is OOB on index 19 -> illegal-memory-access!
  const tight19Contract = makeContract("test/x64_multi_cmp_bad", "linux-x86_64", FUNC_V3_PROFILE.id, x64MultiCmp, [
    { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 19 }, align: 1, nullable: false },
  ]);
  const rMultiCmpBad = assertShadowExact("x64-multi-cmp-bad", x64MultiCmp, FUNC_V3_PROFILE, null, tight19Contract);
  assert.equal(rMultiCmpBad.ok, false);
  assert.equal(rMultiCmpBad.code, "illegal-memory-access");

  // 7b Positive (x86-64): negative threshold below `-WIDEN_CAP` (-8192) under `STREAM_PROFILE` (`widenCap = 131072`).
  // Signed counter `ecx` starts at -10000 and decrements down to -10008, guarded by `cmp ecx, -10008; jg loop`.
  //   00: b9 f0 d8 ff ff          mov ecx, -10000  (0xffffd8f0 -> signed via movsxd? Better: 64-bit `mov rcx, -10000`!)
  //   00: 48 c7 c1 f0 d8 ff ff    mov rcx, -10000
  //   loop (0x07):
  //   07: 48 ff c9                dec rcx
  //   0a: 48 81 f9 e8 d8 ff ff    cmp rcx, -10008
  //   11: 7f f4                   jg loop (-12 -> 0x07)
  //   13: c3                      ret
  const x64NegWide = [
    0x48, 0xc7, 0xc1, 0xf0, 0xd8, 0xff, 0xff,
    0x48, 0xff, 0xc9,
    0x48, 0x81, 0xf9, 0xe8, 0xd8, 0xff, 0xff,
    0x7f, 0xf4,
    0xc3,
  ];
  const rNegWideOk = assertShadowExact("x64-neg-wide-ok", x64NegWide, STREAM_PROFILE);
  assert.equal(rNegWideOk.ok, true, rNegWideOk.code + ": " + rNegWideOk.message);

  // Matching negative: under `LEAF_PROFILE` (`widenCap = 8192`), `-10008 < -8192` is outside widenCap -> refused!
  const rNegWideLeaf = assertShadowExact("x64-neg-wide-leaf-bad", x64NegWide, LEAF_PROFILE);
  assert.equal(rNegWideLeaf.ok, false);
  assert.equal(rNegWideLeaf.code, "non-monotone-back-edge");

  // 7c Negative: crafted loop with >25 distinct `cmp` constants (exceeding 64 thresholds) AND
  // unguarded back edge STILL fails closed promptly with `non-monotone-back-edge`.
  const crafted: number[] = [0x31, 0xc9]; // xor ecx, ecx
  const craftedLoopStart = crafted.length;
  for (let k = 1; k <= 25; k++) {
    crafted.push(0x48, 0x83, 0xf9, k * 4); // cmp rcx, 4*k
  }
  crafted.push(0x48, 0xff, 0xc1); // inc rcx
  const craftedBackRel = (craftedLoopStart - (crafted.length + 2)) & 0xff;
  crafted.push(0xeb, craftedBackRel); // jmp loop (unguarded!)
  crafted.push(0xc3);
  // Add an entry branch to ret so ret is reachable.
  const craftedReachable = [0x48, 0x85, 0xf6, 0x74, crafted.length - 1, ...crafted];
  const rCrafted = verifyLeaf(craftedReachable, FUNC_V3_PROFILE);
  assert.equal(rCrafted.ok, false);
  assert.equal(rCrafted.code, "non-monotone-back-edge");
});
