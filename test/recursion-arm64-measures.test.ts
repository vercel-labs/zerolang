import { test } from "node:test";
import assert from "node:assert/strict";

import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseJson } from "../src/catalog/json.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { FUNC_ARM64_V2_PROFILE } from "../src/verify/isa-arm64.ts";
import type { CallContext } from "../src/verify/calls.ts";

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function a64(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i] as number;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

const ARM64_CLOBBERS = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "flags",
];
const ARM64_PRESERVES = [
  "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];
const X64_CLOBBERS = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
const X64_PRESERVES = ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"];

function parseAndValidate(raw: Record<string, unknown>): RoutineContract {
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.errors));
  return val.value;
}

function makeContract(opts: {
  id: string;
  target: "linux-x86_64" | "linux-aarch64";
  codeBytes: number;
  params: Record<string, unknown>[];
  returns?: Record<string, unknown>[];
  stackBytes: number;
  stackAlign?: 8 | 16;
  recursion?: Record<string, unknown>;
  sideEffect?: "pure" | "mem_write";
  termination?: "bounded_recursion" | "straight_line";
}): RoutineContract {
  const isArm = opts.target === "linux-aarch64";
  return parseAndValidate({
    schema: "zerolang-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target: opts.target,
    isa_profile: isArm ? "zerolang-func-arm64-v2" : "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: opts.codeBytes,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params,
      returns: opts.returns ?? [
        { reg: isArm ? "x0" : "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
      clobbers: isArm ? ARM64_CLOBBERS : X64_CLOBBERS,
      preserves: isArm ? ARM64_PRESERVES : X64_PRESERVES,
      stack_bytes: opts.stackBytes,
      stack_align: opts.stackAlign ?? (isArm ? 16 : 8),
      ...(opts.recursion !== undefined ? { recursion: opts.recursion } : {}),
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: opts.termination ?? (opts.recursion !== undefined ? "bounded_recursion" : "straight_line") },
  });
}

// ---------------------------------------------------------------------------
// 1. AArch64 parity (3-op sub/add/lsr, stp/ldp pre/post-index, str/ldr)
// ---------------------------------------------------------------------------

test("positive: AArch64 direct recursion sum_to_n(x0) and double recursion fib(x0) verify", () => {
  // ARM64 sum_to_n(x0):
  //   00: cbz x0, +0x28 (0x28: ret)
  //   04: stp x29, x30, [sp, #-32]!
  //   08: str x19, [sp, #16]
  //   0c: mov x19, x0
  //   10: sub x0, x0, #1
  //   14: bl  -0x14 (0x00)
  //   18: add x0, x0, x19
  //   1c: ldr x19, [sp, #16]
  //   20: ldp x29, x30, [sp], #32
  //   24: ret
  //   28: ret
  const armSum = a64([
    0xb4000140, // 00: cbz x0, +0x28
    0xa9be7bfd, // 04: stp x29, x30, [sp, #-32]!
    0xf9000bf3, // 08: str x19, [sp, #16]
    0xaa0003f3, // 0c: mov x19, x0
    0xd1000400, // 10: sub x0, x0, #1
    0x97fffffb, // 14: bl -20 (0x00)
    0x8b130000, // 18: add x0, x0, x19
    0xf9400bf3, // 1c: ldr x19, [sp, #16]
    0xa8c27bfd, // 20: ldp x29, x30, [sp], #32
    0xd65f03c0, // 24: ret
    0xd65f03c0, // 28: ret
  ]);
  // 12 nested calls * 32 B frame + 32 B base max frame = 416 B <= 512 B
  const sumC = makeContract({
    id: "test/arm_sum",
    target: "linux-aarch64",
    codeBytes: armSum.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 12 }],
    stackBytes: 416,
    recursion: { measure_reg: "x0", max_depth: 12 },
  });
  const sumCtx: CallContext = {
    callerRangeId: "arm_sum",
    callerVa: 0x1000,
    targets: [{ rangeId: "arm_sum", entryVa: 0x1000, allowedOffsets: [0], contract: sumC, callees: ["arm_sum"] }],
  };
  const sumRes = verifyLeaf(armSum, FUNC_ARM64_V2_PROFILE, sumCtx, sumC);
  assert.equal(sumRes.ok, true, `${sumRes.code}: ${sumRes.message}`);
  assert.equal(sumRes.facts?.maxRecursionDepth, 12);
  assert.equal(sumRes.facts?.stackBytes, 12 * 32 + 32);

  // ARM64 double recursion fib(x0) with `stp x19, x20, [sp, #16]` and 3-op `sub x0, x19, #1` / `#2`:
  //   00: cmp x0, #2
  //   04: b.lo +0x34 (0x38: ret)
  //   08: stp x29, x30, [sp, #-32]!
  //   0c: stp x19, x20, [sp, #16]
  //   10: mov x19, x0
  //   14: sub x0, x19, #1
  //   18: bl -0x18 (0x00)
  //   1c: mov x20, x0
  //   20: sub x0, x19, #2
  //   24: bl -0x24 (0x00)
  //   28: add x0, x0, x20
  //   2c: ldp x19, x20, [sp, #16]
  //   30: ldp x29, x30, [sp], #32
  //   34: ret
  //   38: ret
  const armFib = a64([
    0xf100081f, // 00: cmp x0, #2
    0x540001a3, // 04: b.lo +0x34 (0x38)
    0xa9be7bfd, // 08: stp x29, x30, [sp, #-32]!
    0xa90153f3, // 0c: stp x19, x20, [sp, #16]
    0xaa0003f3, // 10: mov x19, x0
    0xd1000660, // 14: sub x0, x19, #1
    0x97fffffa, // 18: bl -24 (0x00)
    0xaa0003f4, // 1c: mov x20, x0
    0xd1000a60, // 20: sub x0, x19, #2
    0x97fffff7, // 24: bl -36 (0x00)
    0x8b140000, // 28: add x0, x0, x20
    0xa94153f3, // 2c: ldp x19, x20, [sp, #16]
    0xa8c27bfd, // 30: ldp x29, x30, [sp], #32
    0xd65f03c0, // 34: ret
    0xd65f03c0, // 38: ret
  ]);
  const fibC = makeContract({
    id: "test/arm_fib",
    target: "linux-aarch64",
    codeBytes: armFib.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
    stackBytes: 352,
    recursion: { measure_reg: "x0", max_depth: 10 },
  });
  const fibCtx: CallContext = {
    callerRangeId: "arm_fib",
    callerVa: 0x1000,
    targets: [{ rangeId: "arm_fib", entryVa: 0x1000, allowedOffsets: [0], contract: fibC, callees: ["arm_fib"] }],
  };
  const fibRes = verifyLeaf(armFib, FUNC_ARM64_V2_PROFILE, fibCtx, fibC);
  assert.equal(fibRes.ok, true, `${fibRes.code}: ${fibRes.message}`);
  assert.equal(fibRes.facts?.maxRecursionDepth, 10);
});

test("positive: AArch64 stp/ldp measure spill across clobbering helper call and logarithmic lsr recursion verify", () => {
  // 1. Spill measure via `stp x0, x1, [sp, #16]`, call helper that clobbers x0/x1, reload via `ldp x0, x1, [sp, #16]`, recurse!
  //   00: cbz x0, +0x24 (0x24: ret)
  //   04: stp x29, x30, [sp, #-32]!
  //   08: sub x0, x0, #1
  //   0c: stp x0, x1, [sp, #16]
  //   10: bl  +0x1f0 (0x1200)
  //   14: ldp x0, x1, [sp, #16]
  //   18: bl  -0x18 (0x1000)
  //   1c: ldp x29, x30, [sp], #32
  //   20: ret
  //   24: ret
  const armSpill = a64([
    0xb4000120, // 00: cbz x0, +0x24
    0xa9be7bfd, // 04: stp x29, x30, [sp, #-32]!
    0xd1000400, // 08: sub x0, x0, #1
    0xa90107e0, // 0c: stp x0, x1, [sp, #16]
    0x9400007c, // 10: bl +0x1f0 (0x1010 + 0x1f0 = 0x1200)
    0xa94107e0, // 14: ldp x0, x1, [sp, #16]
    0x97fffffa, // 18: bl -24 (0x1000)
    0xa8c27bfd, // 1c: ldp x29, x30, [sp], #32
    0xd65f03c0, // 20: ret
    0xd65f03c0, // 24: ret
  ]);
  const spillC = makeContract({
    id: "test/arm_spill",
    target: "linux-aarch64",
    codeBytes: armSpill.length,
    params: [
      { reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "x1", name: "k", kind: "int", width: 64, signed: false, min: 0, max: 8 },
    ],
    stackBytes: 304,
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const helperC = makeContract({
    id: "test/arm_helper",
    target: "linux-aarch64",
    codeBytes: 16,
    params: [],
    stackBytes: 16,
  });
  const spillCtx: CallContext = {
    callerRangeId: "arm_spill",
    callerVa: 0x1000,
    targets: [
      { rangeId: "arm_spill", entryVa: 0x1000, allowedOffsets: [0], contract: spillC, callees: ["arm_spill", "arm_helper"] },
      { rangeId: "arm_helper", entryVa: 0x1200, allowedOffsets: [0], contract: helperC, callees: [] },
    ],
  };
  const spillRes = verifyLeaf(armSpill, FUNC_ARM64_V2_PROFILE, spillCtx, spillC);
  assert.equal(spillRes.ok, true, `${spillRes.code}: ${spillRes.message}`);

  // 2. ARM64 logarithmic `lsr x0, x0, #1` with `n in [0, 65535]` and `max_depth: 16` (17 activations including base)!
  //   00: cbz x0, +0x18 (0x18: ret)
  //   04: stp x29, x30, [sp, #-16]!
  //   08: lsr x0, x0, #1
  //   0c: bl  -0x0c (0x00)
  //   10: ldp x29, x30, [sp], #16
  //   14: ret
  //   18: ret
  const armHalve = a64([
    0xb40000c0, // 00: cbz x0, +0x18
    0xa9bf7bfd, // 04: stp x29, x30, [sp, #-16]!
    0xd341fc00, // 08: lsr x0, x0, #1
    0x97fffffd, // 0c: bl -12 (0x00)
    0xa8c17bfd, // 10: ldp x29, x30, [sp], #16
    0xd65f03c0, // 14: ret
    0xd65f03c0, // 18: ret
  ]);
  // 16 nested calls * 16 B + 16 B base = 272 B <= 512 B
  const halveC = makeContract({
    id: "test/arm_halve_log",
    target: "linux-aarch64",
    codeBytes: armHalve.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 65535 }],
    stackBytes: 272,
    recursion: { measure_reg: "x0", max_depth: 16 },
  });
  const halveCtx: CallContext = {
    callerRangeId: "arm_halve_log",
    callerVa: 0x1000,
    targets: [{ rangeId: "arm_halve_log", entryVa: 0x1000, allowedOffsets: [0], contract: halveC, callees: ["arm_halve_log"] }],
  };
  const halveRes = verifyLeaf(armHalve, FUNC_ARM64_V2_PROFILE, halveCtx, halveC);
  assert.equal(halveRes.ok, true, `${halveRes.code}: ${halveRes.message}`);
  assert.equal(halveRes.facts?.maxRecursionDepth, 16);
  assert.equal(halveRes.facts?.stackBytes, 16 * 16 + 16);
});

test("negative: AArch64 non-decreasing recursion, overwritten spill slot, and depth overflow fail closed", () => {
  // 1. Non-decreasing ARM64 call (omits `sub`) -> recursion-unbounded
  const armNonDec = a64([
    0xb40000a0, // 00: cbz x0, +0x14
    0xa9bf7bfd, // 04: stp x29, x30, [sp, #-16]!
    0x97fffffe, // 08: bl -8 (0x00)
    0xa8c17bfd, // 0c: ldp x29, x30, [sp], #16
    0xd65f03c0, // 10: ret
    0xd65f03c0, // 14: ret
  ]);
  const c1 = makeContract({
    id: "test/arm_nondec",
    target: "linux-aarch64",
    codeBytes: armNonDec.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
    stackBytes: 144,
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const r1 = verifyLeaf(
    armNonDec,
    FUNC_ARM64_V2_PROFILE,
    { callerRangeId: "arm_nondec", callerVa: 0x1000, targets: [{ rangeId: "arm_nondec", entryVa: 0x1000, allowedOffsets: [0], contract: c1, callees: ["arm_nondec"] }] },
    c1,
  );
  assert.equal(r1.ok, false);
  assert.equal(r1.code, "recursion-unbounded");

  // 2. Overwritten stack spill (`str x0, [sp, #16]; movz x2, #5; str x2, [sp, #16]; ldr x0, [sp, #16]; bl self`) -> recursion-unbounded
  const armOverwrite = a64([
    0xb4000140, // 00: cbz x0, +0x28
    0xa9be7bfd, // 04: stp x29, x30, [sp, #-32]!
    0xd1000400, // 08: sub x0, x0, #1
    0xf9000be0, // 0c: str x0, [sp, #16]
    0xd28000a2, // 10: movz x2, #5
    0xf9000be2, // 14: str x2, [sp, #16] (overwrites spilled measure!)
    0xf9400be0, // 18: ldr x0, [sp, #16]
    0x97fffff9, // 1c: bl -28 (0x00)
    0xa8c27bfd, // 20: ldp x29, x30, [sp], #32
    0xd65f03c0, // 24: ret
    0xd65f03c0, // 28: ret
  ]);
  const c2 = makeContract({
    id: "test/arm_overwrite",
    target: "linux-aarch64",
    codeBytes: armOverwrite.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
    stackBytes: 288,
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const r2 = verifyLeaf(
    armOverwrite,
    FUNC_ARM64_V2_PROFILE,
    { callerRangeId: "arm_overwrite", callerVa: 0x1000, targets: [{ rangeId: "arm_overwrite", entryVa: 0x1000, allowedOffsets: [0], contract: c2, callees: ["arm_overwrite"] }] },
    c2,
  );
  assert.equal(r2.ok, false);
  assert.equal(r2.code, "recursion-unbounded");

  // 3. ARM64 logarithmic `lsr x0, x0, #1` with `n in [0, 65536]` exceeding `max_depth: 16` (needs 17 nested calls / 18 activations) -> recursion-depth-exceeded
  const armHalve = a64([
    0xb40000c0,
    0xa9bf7bfd,
    0xd341fc00,
    0x97fffffd,
    0xa8c17bfd,
    0xd65f03c0,
    0xd65f03c0,
  ]);
  const c3 = makeContract({
    id: "test/arm_halve_over",
    target: "linux-aarch64",
    codeBytes: armHalve.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 65536 }],
    stackBytes: 272,
    recursion: { measure_reg: "x0", max_depth: 16 },
  });
  const r3 = verifyLeaf(
    armHalve,
    FUNC_ARM64_V2_PROFILE,
    { callerRangeId: "arm_halve_over", callerVa: 0x1000, targets: [{ rangeId: "arm_halve_over", entryVa: 0x1000, allowedOffsets: [0], contract: c3, callees: ["arm_halve_over"] }] },
    c3,
  );
  assert.equal(r3.ok, false);
  assert.equal(r3.code, "recursion-depth-exceeded");
});

// ---------------------------------------------------------------------------
// 2. Provably-disjoint non-stack spill preservation (x86-64 and AArch64)
// ---------------------------------------------------------------------------

test("positive: spilled measure survives bounds-proved non-stack buffer write on x86-64 and AArch64", () => {
  // x86-64 recursive writer: spills `dec rdi` to `[rsp]`, writes `[rsi]` (declared `"scratch"` 64B), reloads `[rsp]`, recurses!
  //   00: 48 83 ec 08             sub rsp, 8
  //   04: 48 85 ff                test rdi, rdi
  //   07: 74 17                   jz base (0x20)
  //   09: 48 ff cf                dec rdi
  //   0c: 48 89 3c 24             mov [rsp], rdi
  //   10: 48 89 3e                mov [rsi], rdi  ; proven non-stack scratch write!
  //   13: 48 8b 3c 24             mov rdi, [rsp]
  //   17: e8 e4 ff ff ff          call 0x00 (end=0x1c -> rel=-28 = 0xffffffe4)
  //   1c: 48 83 c4 08             add rsp, 8
  //   20: 48 83 c4 08             (wait: jump base to 0x22!)
  const x64Writer: number[] = [
    0x48, 0x83, 0xec, 0x08, // 00: sub rsp, 8
    0x48, 0x85, 0xff,       // 04: test rdi, rdi
    0x74, 0x18,             // 07: jz 0x21 (base)
    0x48, 0xff, 0xcf,       // 09: dec rdi
    0x48, 0x89, 0x3c, 0x24, // 0c: mov [rsp], rdi
    0x48, 0x89, 0x3e,       // 10: mov [rsi], rdi
    0x48, 0x8b, 0x3c, 0x24, // 13: mov rdi, [rsp]
    0xe8, ...le32(-28),     // 17: call 0x00 (end=0x1c)
    0x48, 0x83, 0xc4, 0x08, // 1c: add rsp, 8
    0xc3,                   // 20: ret
    0x31, 0xc0,             // 21: xor eax, eax
    0x48, 0x83, 0xc4, 0x08, // 23: add rsp, 8
    0xc3,                   // 27: ret
  ];
  const x64C = makeContract({
    id: "test/x64_writer",
    target: "linux-x86_64",
    codeBytes: x64Writer.length,
    params: [
      { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "rsi", name: "out", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 8, nullable: false },
    ],
    stackBytes: 136,
    sideEffect: "mem_write",
    recursion: { measure_reg: "rdi", max_depth: 8 },
  });
  const x64Res = verifyLeaf(
    x64Writer,
    FUNC_V2_PROFILE,
    { callerRangeId: "x64_writer", callerVa: 0x1000, targets: [{ rangeId: "x64_writer", entryVa: 0x1000, allowedOffsets: [0], contract: x64C, callees: ["x64_writer"] }] },
    x64C,
  );
  assert.equal(x64Res.ok, true, `${x64Res.code}: ${x64Res.message}`);

  // AArch64 recursive writer: spills `sub x0, x0, #1` to `[sp, #16]`, stores `str xzr, [x1]` (scratch 64B), reloads `[sp, #16]`, recurses!
  const armWriter = a64([
    0xb4000120, // 00: cbz x0, +0x24 (0x24: ret)
    0xa9be7bfd, // 04: stp x29, x30, [sp, #-32]!
    0xd1000400, // 08: sub x0, x0, #1
    0xf9000be0, // 0c: str x0, [sp, #16]
    0xf900003f, // 10: str xzr, [x1]
    0xf9400be0, // 14: ldr x0, [sp, #16]
    0x97fffffa, // 18: bl -24 (0x00)
    0xa8c27bfd, // 1c: ldp x29, x30, [sp], #32
    0xd65f03c0, // 20: ret
    0xd65f03c0, // 24: ret
  ]);
  const armC = makeContract({
    id: "test/arm_writer",
    target: "linux-aarch64",
    codeBytes: armWriter.length,
    params: [
      { reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "x1", name: "out", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 8, nullable: false },
    ],
    stackBytes: 288,
    sideEffect: "mem_write",
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const armRes = verifyLeaf(
    armWriter,
    FUNC_ARM64_V2_PROFILE,
    { callerRangeId: "arm_writer", callerVa: 0x1000, targets: [{ rangeId: "arm_writer", entryVa: 0x1000, allowedOffsets: [0], contract: armC, callees: ["arm_writer"] }] },
    armC,
  );
  assert.equal(armRes.ok, true, `${armRes.code}: ${armRes.message}`);
});

test("negative: store through possibly-stack-aliasing pointer clears spilled measure on x86-64 and AArch64", () => {
  // Same x86-64 writer, EXCEPT `rsi` may point to `"stack"` -> MUST clear spilled slots and fail closed!
  const x64Writer: number[] = [
    0x48, 0x83, 0xec, 0x08,
    0x48, 0x85, 0xff,
    0x74, 0x18,
    0x48, 0xff, 0xcf,
    0x48, 0x89, 0x3c, 0x24,
    0x48, 0x89, 0x3e,
    0x48, 0x8b, 0x3c, 0x24,
    0xe8, ...le32(-28),
    0x48, 0x83, 0xc4, 0x08,
    0xc3,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x08,
    0xc3,
  ];
  const x64StackAliasC = makeContract({
    id: "test/x64_stack_alias",
    target: "linux-x86_64",
    codeBytes: x64Writer.length,
    params: [
      { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "rsi", name: "out", kind: "ptr", access: "write", regions: ["stack"], span_bytes: { op: "const", value: 64 }, align: 8, nullable: false },
    ],
    stackBytes: 136,
    sideEffect: "mem_write",
    recursion: { measure_reg: "rdi", max_depth: 8 },
  });
  const x64Res = verifyLeaf(
    x64Writer,
    FUNC_V2_PROFILE,
    { callerRangeId: "x64_stack_alias", callerVa: 0x1000, targets: [{ rangeId: "x64_stack_alias", entryVa: 0x1000, allowedOffsets: [0], contract: x64StackAliasC, callees: ["x64_stack_alias"] }] },
    x64StackAliasC,
  );
  assert.equal(x64Res.ok, false, "store through stack-region pointer must invalidate spilled measure");
  assert.equal(x64Res.code, "recursion-unbounded");

  // Same ARM64 writer with `regions: ["stack"]` -> MUST fail closed!
  const armWriter = a64([
    0xb4000120,
    0xa9be7bfd,
    0xd1000400,
    0xf9000be0,
    0xf900003f,
    0xf9400be0,
    0x97fffffa,
    0xa8c27bfd,
    0xd65f03c0,
    0xd65f03c0,
  ]);
  const armStackAliasC = makeContract({
    id: "test/arm_stack_alias",
    target: "linux-aarch64",
    codeBytes: armWriter.length,
    params: [
      { reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "x1", name: "out", kind: "ptr", access: "write", regions: ["stack"], span_bytes: { op: "const", value: 64 }, align: 8, nullable: false },
    ],
    stackBytes: 288,
    sideEffect: "mem_write",
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const armRes = verifyLeaf(
    armWriter,
    FUNC_ARM64_V2_PROFILE,
    { callerRangeId: "arm_stack_alias", callerVa: 0x1000, targets: [{ rangeId: "arm_stack_alias", entryVa: 0x1000, allowedOffsets: [0], contract: armStackAliasC, callees: ["arm_stack_alias"] }] },
    armStackAliasC,
  );
  assert.equal(armRes.ok, false, "ARM64 store through stack-region pointer must invalidate spilled measure");
  assert.equal(armRes.code, "recursion-unbounded");

  // Multi-region `["scratch", "stack"]` pointer may alias stack -> MUST also clear spilled measure!
  const x64MultiAliasC = makeContract({
    id: "test/x64_multi_alias",
    target: "linux-x86_64",
    codeBytes: x64Writer.length,
    params: [
      { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "rsi", name: "out", kind: "ptr", access: "write", regions: ["scratch", "stack"], span_bytes: { op: "const", value: 64 }, align: 8, nullable: false },
    ],
    stackBytes: 136,
    sideEffect: "mem_write",
    recursion: { measure_reg: "rdi", max_depth: 8 },
  });
  const multiRes = verifyLeaf(
    x64Writer,
    FUNC_V2_PROFILE,
    { callerRangeId: "x64_multi_alias", callerVa: 0x1000, targets: [{ rangeId: "x64_multi_alias", entryVa: 0x1000, allowedOffsets: [0], contract: x64MultiAliasC, callees: ["x64_multi_alias"] }] },
    x64MultiAliasC,
  );
  assert.equal(multiRes.ok, false, "store through multi-region ['scratch','stack'] pointer must fail closed");
  assert.equal(multiRes.code, "recursion-unbounded");
});

test("positive & negative: AArch64 explicit sub/add sp spill retention vs deallocated-slot invalidation", () => {
  // Positive: `stp x29, x30, [sp, #-16]!; sub sp, sp, #16; str x0, [sp, #0]; bl helper; ldr x0, [sp, #0]; add sp, sp, #16; bl self; ldp x29, x30, [sp], #16; ret`
  const armSubSpClean = a64([
    0xb4000160, // 00: cbz x0, +0x2c (0x2c: ret)
    0xa9bf7bfd, // 04: stp x29, x30, [sp, #-16]!
    0xd10043ff, // 08: sub sp, sp, #16
    0xd1000400, // 0c: sub x0, x0, #1
    0xf90003e0, // 10: str x0, [sp, #0]
    0x9400007b, // 14: bl 0x1200
    0xf94003e0, // 18: ldr x0, [sp, #0]
    0x910043ff, // 1c: add sp, sp, #16
    0x97fffff8, // 20: bl 0x1000
    0xa8c17bfd, // 24: ldp x29, x30, [sp], #16
    0xd65f03c0, // 28: ret
    0xd65f03c0, // 2c: ret
  ]);
  const okC = makeContract({
    id: "test/arm_sub_sp_ok",
    target: "linux-aarch64",
    codeBytes: armSubSpClean.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
    stackBytes: 304,
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const helperC = makeContract({
    id: "test/arm_helper_sp",
    target: "linux-aarch64",
    codeBytes: 16,
    params: [],
    stackBytes: 16,
  });
  const okRes = verifyLeaf(
    armSubSpClean,
    FUNC_ARM64_V2_PROFILE,
    {
      callerRangeId: "arm_sub_sp_ok",
      callerVa: 0x1000,
      targets: [
        { rangeId: "arm_sub_sp_ok", entryVa: 0x1000, allowedOffsets: [0], contract: okC, callees: ["arm_sub_sp_ok", "arm_helper_sp"] },
        { rangeId: "arm_helper_sp", entryVa: 0x1200, allowedOffsets: [0], contract: helperC, callees: [] },
      ],
    },
    okC,
  );
  assert.equal(okRes.ok, true, `${okRes.code}: ${okRes.message}`);

  // Negative: deallocate with `add sp, sp, #16`, call helper (which clobbers below sp), reallocate `sub sp, sp, #16`, reload stale `[sp, #0]` -> MUST fail closed!
  const armStaleSp = a64([
    0xb40001e0, // 00: cbz x0, +0x3c (0x3c: ret)
    0xa9bf7bfd, // 04: stp x29, x30, [sp, #-16]!
    0xd10043ff, // 08: sub sp, sp, #16
    0xd1000400, // 0c: sub x0, x0, #1
    0xf90003e0, // 10: str x0, [sp, #0]
    0x910043ff, // 14: add sp, sp, #16  (deallocates spilled slot!)
    0x9400007a, // 18: bl 0x1200 (0x1018 + 0x1e8 = 0x1200)
    0xd10043ff, // 1c: sub sp, sp, #16  (re-allocates uninitialized slot!)
    0xf94003e0, // 20: ldr x0, [sp, #0]
    0x910043ff, // 24: add sp, sp, #16
    0xf1001c1f, // 28: cmp x0, #7
    0x54000068, // 2c: b.hi +0x0c (0x38: ldp; ret)
    0x97fffff4, // 30: bl -48 (0x1000)
    0xa8c17bfd, // 34: ldp x29, x30, [sp], #16
    0xd65f03c0, // 38: ret  (wait: b.hi -> 0x34! 0x34 - 0x2c = +8 -> 0x54000048)
    0xd65f03c0, // 3c: ret
  ]);
  armStaleSp[0x2c] = 0x48; // b.hi +8 -> 0x34 (ldp x29, x30, [sp], #16; ret)
  const staleC = makeContract({
    id: "test/arm_stale_sp",
    target: "linux-aarch64",
    codeBytes: armStaleSp.length,
    params: [{ reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
    stackBytes: 304,
    recursion: { measure_reg: "x0", max_depth: 8 },
  });
  const staleRes = verifyLeaf(
    armStaleSp,
    FUNC_ARM64_V2_PROFILE,
    {
      callerRangeId: "arm_stale_sp",
      callerVa: 0x1000,
      targets: [
        { rangeId: "arm_stale_sp", entryVa: 0x1000, allowedOffsets: [0], contract: staleC, callees: ["arm_stale_sp", "arm_helper_sp"] },
        { rangeId: "arm_helper_sp", entryVa: 0x1200, allowedOffsets: [0], contract: helperC, callees: [] },
      ],
    },
    staleC,
  );
  assert.equal(staleRes.ok, false, "ARM64 deallocated stack slot must not retain stale recursion delta");
  assert.equal(staleRes.code, "recursion-unbounded");
});

// ---------------------------------------------------------------------------
// 3. Logarithmic activation count (`floor(bits / k) + 1`, counting base activation)
// ---------------------------------------------------------------------------

test("positive & negative: logarithmic shr depth bounds (k=1 and k=2, exact base-activation count, mixed site refusal)", () => {
  const x64Halve1: number[] = [
    0x48, 0x85, 0xff,   // 00: test rdi, rdi
    0x74, 0x0c,         // 03: jz 0x11
    0x48, 0xd1, 0xef,   // 05: shr rdi, 1
    0xe8, ...le32(-13), // 08: call 0x00
    0x48, 0xff, 0xc0,   // 0d: inc rax
    0xc3,               // 10: ret
    0x31, 0xc0,         // 11: xor eax, eax
    0xc3,               // 13: ret
  ];

  // Positive: n in [0, 65535] (16 bits), k = 1 -> 16 nested calls (17 activations) <= max_depth 16
  const ok65535 = makeContract({
    id: "test/log_k1_ok",
    target: "linux-x86_64",
    codeBytes: x64Halve1.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 65535 }],
    stackBytes: 128,
    recursion: { measure_reg: "rdi", max_depth: 16 },
  });
  const rOk1 = verifyLeaf(
    x64Halve1,
    FUNC_V2_PROFILE,
    { callerRangeId: "log_k1_ok", callerVa: 0x1000, targets: [{ rangeId: "log_k1_ok", entryVa: 0x1000, allowedOffsets: [0], contract: ok65535, callees: ["log_k1_ok"] }] },
    ok65535,
  );
  assert.equal(rOk1.ok, true, `${rOk1.code}: ${rOk1.message}`);

  // Negative: n in [0, 65536] (17 bits), k = 1 -> 17 nested calls > max_depth 16 -> recursion-depth-exceeded
  const over65536 = makeContract({
    id: "test/log_k1_over",
    target: "linux-x86_64",
    codeBytes: x64Halve1.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 65536 }],
    stackBytes: 128,
    recursion: { measure_reg: "rdi", max_depth: 16 },
  });
  const rOver1 = verifyLeaf(
    x64Halve1,
    FUNC_V2_PROFILE,
    { callerRangeId: "log_k1_over", callerVa: 0x1000, targets: [{ rangeId: "log_k1_over", entryVa: 0x1000, allowedOffsets: [0], contract: over65536, callees: ["log_k1_over"] }] },
    over65536,
  );
  assert.equal(rOver1.ok, false);
  assert.equal(rOver1.code, "recursion-depth-exceeded");

  // k = 2 (`shr rdi, 2`): n = 16 -> 4 -> 1 -> 0 requires 3 nested calls (4 activations)!
  const x64Shr2: number[] = [
    0x48, 0x85, 0xff,       // 00: test rdi, rdi
    0x74, 0x0d,             // 03: jz 0x12
    0x48, 0xc1, 0xef, 0x02, // 05: shr rdi, 2
    0xe8, ...le32(-14),     // 09: call 0x00 (end=0x0e)
    0x48, 0xff, 0xc0,       // 0e: inc rax
    0xc3,                   // 11: ret
    0x31, 0xc0,             // 12: xor eax, eax
    0xc3,                   // 14: ret
  ];
  const k2Ok = makeContract({
    id: "test/log_k2_ok",
    target: "linux-x86_64",
    codeBytes: x64Shr2.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
    stackBytes: 32,
    recursion: { measure_reg: "rdi", max_depth: 3 },
  });
  const rK2Ok = verifyLeaf(
    x64Shr2,
    FUNC_V2_PROFILE,
    { callerRangeId: "log_k2_ok", callerVa: 0x1000, targets: [{ rangeId: "log_k2_ok", entryVa: 0x1000, allowedOffsets: [0], contract: k2Ok, callees: ["log_k2_ok"] }] },
    k2Ok,
  );
  assert.equal(rK2Ok.ok, true, `${rK2Ok.code}: ${rK2Ok.message}`);

  // Negative: n = 16 with k = 2 and max_depth = 2 (undercounted floor(5/2)=2) -> MUST fail closed!
  const k2Under = makeContract({
    id: "test/log_k2_under",
    target: "linux-x86_64",
    codeBytes: x64Shr2.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
    stackBytes: 32,
    recursion: { measure_reg: "rdi", max_depth: 2 },
  });
  const rK2Under = verifyLeaf(
    x64Shr2,
    FUNC_V2_PROFILE,
    { callerRangeId: "log_k2_under", callerVa: 0x1000, targets: [{ rangeId: "log_k2_under", entryVa: 0x1000, allowedOffsets: [0], contract: k2Under, callees: ["log_k2_under"] }] },
    k2Under,
  );
  assert.equal(rK2Under.ok, false);
  assert.equal(rK2Under.code, "recursion-depth-exceeded");

  // Negative: mixed site (one branch `shr rdi, 1`, other branch `dec rdi`) with n in [0, 100], max_depth = 10 -> MUST fail closed!
  //   00: 48 85 ff          test rdi, rdi
  //   03: 74 17             jz 0x1c (base)
  //   05: f6 c7 01          test dil, 1
  //   08: 74 09             jz 0x13 (even: shr)
  //   0a: 48 ff cf          dec rdi
  //   0d: e8 ee ff ff ff    call 0x00 (end=0x12 -> rel=-18)
  //   12: c3                ret
  //   13: 48 d1 ef          shr rdi, 1
  //   16: e8 e5 ff ff ff    call 0x00 (end=0x1b -> rel=-27)
  //   1b: c3                ret
  //   1c: 31 c0             xor eax, eax
  //   1e: c3                ret
  const mixed: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x17,
    0xf6, 0xc7, 0x01,
    0x74, 0x09,
    0x48, 0xff, 0xcf,
    0xe8, ...le32(-18),
    0xc3,
    0x48, 0xd1, 0xef,
    0xe8, ...le32(-27),
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const mixedC = makeContract({
    id: "test/mixed_log_lin",
    target: "linux-x86_64",
    codeBytes: mixed.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
    stackBytes: 80,
    recursion: { measure_reg: "rdi", max_depth: 10 },
  });
  const rMixed = verifyLeaf(
    mixed,
    FUNC_V2_PROFILE,
    { callerRangeId: "mixed_log_lin", callerVa: 0x1000, targets: [{ rangeId: "mixed_log_lin", entryVa: 0x1000, allowedOffsets: [0], contract: mixedC, callees: ["mixed_log_lin"] }] },
    mixedC,
  );
  assert.equal(rMixed.ok, false, "mixed shr + dec routine must not use logarithmic depth bound");
  assert.equal(rMixed.code, "recursion-depth-exceeded");
});

// ---------------------------------------------------------------------------
// 4. Interval measure `measure_expr: { op: "sub", hi_reg, lo_reg }` (`hi - lo`)
// ---------------------------------------------------------------------------

test("positive: binary search interval measure hi - lo verifies on x86-64 and AArch64 (logarithmic depth)", () => {
  // x86-64 binary search bsearch(rdi=lo, rsi=hi, rdx=flag) with `hi - lo` in [0, 1024], `max_depth: 11`:
  //   00: 48 39 f7          cmp rdi, rsi
  //   03: 73 21             jae base (0x26)
  //   05: 48 89 f8          mov rax, rdi
  //   08: 48 01 f0          add rax, rsi
  //   0b: 48 d1 e8          shr rax, 1
  //   0e: 48 85 d2          test rdx, rdx
  //   11: 74 09             jz right (0x1c)
  //   13: 48 89 c6          mov rsi, rax          ; left half: (lo, mid)
  //   16: e8 e5 ff ff ff    call 0x00 (end=0x1b -> rel=-27)
  //   1b: c3                ret
  //   1c: 48 8d 78 01       lea rdi, [rax + 1]    ; right half: (mid + 1, hi)
  //   20: e8 db ff ff ff    call 0x00 (end=0x25 -> rel=-37)
  //   25: c3                ret
  //   26: 31 c0             xor eax, eax          ; base (jae rel8 = 0x26 - 0x05 = 0x21)
  //   28: c3                ret
  const x64Bsearch: number[] = [
    0x48, 0x39, 0xf7,
    0x73, 0x21,
    0x48, 0x89, 0xf8,
    0x48, 0x01, 0xf0,
    0x48, 0xd1, 0xe8,
    0x48, 0x85, 0xd2,
    0x74, 0x09,
    0x48, 0x89, 0xc6,
    0xe8, ...le32(-27),
    0xc3,
    0x48, 0x8d, 0x78, 0x01,
    0xe8, ...le32(-37),
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const x64BsC = makeContract({
    id: "test/x64_bsearch",
    target: "linux-x86_64",
    codeBytes: x64Bsearch.length,
    params: [
      { reg: "rdi", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      { reg: "rsi", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      { reg: "rdx", name: "dir", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    stackBytes: 88,
    recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 11 },
  });
  const x64BsRes = verifyLeaf(
    x64Bsearch,
    FUNC_V2_PROFILE,
    { callerRangeId: "x64_bsearch", callerVa: 0x1000, targets: [{ rangeId: "x64_bsearch", entryVa: 0x1000, allowedOffsets: [0], contract: x64BsC, callees: ["x64_bsearch"] }] },
    x64BsC,
  );
  assert.equal(x64BsRes.ok, true, `${x64BsRes.code}: ${x64BsRes.message}`);
  assert.equal(x64BsRes.facts?.maxRecursionDepth, 11);

  // AArch64 binary search bsearch(x1=lo, x2=hi, x0=dir) with `hi - lo` in [0, 1024], `max_depth: 11`:
  //   00: cmp x1, x2
  //   04: b.hs base (+0x34 -> 0x38)
  //   08: stp x29, x30, [sp, #-16]!
  //   0c: add x3, x1, x2
  //   10: lsr x3, x3, #1
  //   14: cbz x0, right (+0x14 -> 0x28)
  //   18: mov x2, x3           ; left half: (lo, mid)
  //   1c: bl  -0x1c (0x00)
  //   20: ldp x29, x30, [sp], #16
  //   24: ret
  //   28: add x1, x3, #1       ; right half: (mid + 1, hi)
  //   2c: bl  -0x2c (0x00)
  //   30: ldp x29, x30, [sp], #16
  //   34: ret
  //   38: movz x0, #0          ; base
  //   3c: ret
  const armBsearch = a64([
    0xeb02003f, // 00: cmp x1, x2
    0x540001a2, // 04: b.hs +0x34 (0x38)
    0xa9bf7bfd, // 08: stp x29, x30, [sp, #-16]!
    0x8b020023, // 0c: add x3, x1, x2
    0xd341fc63, // 10: lsr x3, x3, #1
    0xb40000a0, // 14: cbz x0, +0x14 (0x28)
    0xaa0303e2, // 18: mov x2, x3
    0x97fffff9, // 1c: bl -28 (0x00)
    0xa8c17bfd, // 20: ldp x29, x30, [sp], #16
    0xd65f03c0, // 24: ret
    0x91000461, // 28: add x1, x3, #1
    0x97fffff5, // 2c: bl -44 (0x00)
    0xa8c17bfd, // 30: ldp x29, x30, [sp], #16
    0xd65f03c0, // 34: ret
    0xd2800000, // 38: movz x0, #0
    0xd65f03c0, // 3c: ret
  ]);
  const armBsC = makeContract({
    id: "test/arm_bsearch",
    target: "linux-aarch64",
    codeBytes: armBsearch.length,
    params: [
      { reg: "x0", name: "dir", kind: "int", width: 64, signed: false, min: 0, max: 1 },
      { reg: "x1", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      { reg: "x2", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
    ],
    stackBytes: 192,
    recursion: { measure_expr: { op: "sub", hi_reg: "x2", lo_reg: "x1" }, max_depth: 11 },
  });
  const armBsRes = verifyLeaf(
    armBsearch,
    FUNC_ARM64_V2_PROFILE,
    { callerRangeId: "arm_bsearch", callerVa: 0x1000, targets: [{ rangeId: "arm_bsearch", entryVa: 0x1000, allowedOffsets: [0], contract: armBsC, callees: ["arm_bsearch"] }] },
    armBsC,
  );
  assert.equal(armBsRes.ok, true, `${armBsRes.code}: ${armBsRes.message}`);
  assert.equal(armBsRes.facts?.maxRecursionDepth, 11);
});

test("negative: unsound binary search (missing +1 on right half, weak ja guard, depth overflow, bad schema) fail closed", () => {
  // 1. Classic infinite-loop bug: right half calls `(mid, hi)` instead of `(mid + 1, hi)` when `hi - lo == 1`!
  const buggyRight: number[] = [
    0x48, 0x39, 0xf7,       // 00: cmp rdi, rsi
    0x73, 0x12,             // 03: jae 0x17
    0x48, 0x89, 0xf8,       // 05: mov rax, rdi
    0x48, 0x01, 0xf0,       // 08: add rax, rsi
    0x48, 0xd1, 0xe8,       // 0b: shr rax, 1
    0x48, 0x89, 0xc7,       // 0e: mov rdi, rax  (BUG: forgot + 1!)
    0xe8, ...le32(-22),     // 11: call 0x00 (end=0x16)
    0xc3,                   // 16: ret
    0x31, 0xc0,             // 17: xor eax, eax
    0xc3,                   // 19: ret
  ];
  const cBug = makeContract({
    id: "test/bsearch_bug",
    target: "linux-x86_64",
    codeBytes: buggyRight.length,
    params: [
      { reg: "rdi", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      { reg: "rsi", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
    ],
    stackBytes: 88,
    recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 11 },
  });
  const rBug = verifyLeaf(
    buggyRight,
    FUNC_V2_PROFILE,
    { callerRangeId: "bsearch_bug", callerVa: 0x1000, targets: [{ rangeId: "bsearch_bug", entryVa: 0x1000, allowedOffsets: [0], contract: cBug, callees: ["bsearch_bug"] }] },
    cBug,
  );
  assert.equal(rBug.ok, false, "bsearch calling (mid, hi) with lo < hi guard loops forever on hi-lo=1");
  assert.equal(rBug.code, "recursion-unbounded");

  // 2. Weak `ja` guard (allows `lo == hi` to fall through and call `(lo, lo)` forever!)
  const weakGuard: number[] = [
    0x48, 0x39, 0xf7,       // 00: cmp rdi, rsi
    0x77, 0x12,             // 03: ja 0x17 (BUG: should be jae!)
    0x48, 0x89, 0xf8,       // 05: mov rax, rdi
    0x48, 0x01, 0xf0,       // 08: add rax, rsi
    0x48, 0xd1, 0xe8,       // 0b: shr rax, 1
    0x48, 0x89, 0xc6,       // 0e: mov rsi, rax
    0xe8, ...le32(-22),     // 11: call 0x00 (end=0x16)
    0xc3,                   // 16: ret
    0x31, 0xc0,             // 17: xor eax, eax
    0xc3,                   // 19: ret
  ];
  const cWeak = makeContract({
    id: "test/bsearch_weak",
    target: "linux-x86_64",
    codeBytes: weakGuard.length,
    params: [
      { reg: "rdi", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      { reg: "rsi", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
    ],
    stackBytes: 88,
    recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 11 },
  });
  const rWeak = verifyLeaf(
    weakGuard,
    FUNC_V2_PROFILE,
    { callerRangeId: "bsearch_weak", callerVa: 0x1000, targets: [{ rangeId: "bsearch_weak", entryVa: 0x1000, allowedOffsets: [0], contract: cWeak, callees: ["bsearch_weak"] }] },
    cWeak,
  );
  assert.equal(rWeak.ok, false, "bsearch with ja instead of jae allows lo == hi infinite recursion");
  assert.equal(rWeak.code, "recursion-unbounded");

  // 3. Depth overflow on valid binary search (`hi - lo` up to 1024 needs 11 nested calls, max_depth = 10 -> fails!)
  const validLeft: number[] = [
    0x48, 0x39, 0xf7,
    0x73, 0x12,
    0x48, 0x89, 0xf8,
    0x48, 0x01, 0xf0,
    0x48, 0xd1, 0xe8,
    0x48, 0x89, 0xc6,
    0xe8, ...le32(-22),
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const cOver = makeContract({
    id: "test/bsearch_over",
    target: "linux-x86_64",
    codeBytes: validLeft.length,
    params: [
      { reg: "rdi", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
      { reg: "rsi", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 1024 },
    ],
    stackBytes: 80,
    recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 10 },
  });
  const rOver = verifyLeaf(
    validLeft,
    FUNC_V2_PROFILE,
    { callerRangeId: "bsearch_over", callerVa: 0x1000, targets: [{ rangeId: "bsearch_over", entryVa: 0x1000, allowedOffsets: [0], contract: cOver, callees: ["bsearch_over"] }] },
    cOver,
  );
  assert.equal(rOver.ok, false);
  assert.equal(rOver.code, "recursion-depth-exceeded");

  // 4. Schema validation rejects invalid `abi.recursion` declarations
  const badSchemas: Record<string, unknown>[] = [
    { max_depth: 8 }, // neither measure_reg nor measure_expr
    { measure_reg: "rdi", measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 8 }, // both
    { measure_expr: { op: "sub", hi_reg: "rdi", lo_reg: "rdi" }, max_depth: 8 }, // identical hi_reg and lo_reg
    { measure_expr: { op: "add", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 8 }, // disallowed op
    { measure_reg: "rdi", max_depth: 8, frame_bytes: -8 }, // negative frame_bytes
  ];
  for (const rec of badSchemas) {
    const raw = {
      schema: "zerolang-contract-v1",
      id: "test/bad_schema",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: 16,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "rdi", name: "lo", kind: "int", width: 64, signed: false, min: 0, max: 16 },
          { reg: "rsi", name: "hi", kind: "int", width: 64, signed: false, min: 0, max: 16 },
        ],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
        clobbers: X64_CLOBBERS,
        preserves: X64_PRESERVES,
        stack_bytes: 64,
        stack_align: 8,
        recursion: rec,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "bounded_recursion" },
    };
    const parsed = parseJson(JSON.stringify(raw));
    assert.equal(parsed.ok, true);
    const val = validateContract(parsed.value);
    assert.equal(val.ok, false, `expected schema error for ${JSON.stringify(rec)}`);
  }
});

// ---------------------------------------------------------------------------
// 5. Asymmetric mutual recursion SCC worst-case stack
// ---------------------------------------------------------------------------

test("positive & negative: asymmetric mutual recursion SCC worst-case stack (no identical-frame requirement)", () => {
  // Routine A (tiny frame: 8 B return addr only) at 0x1000 calls B at 0x1100:
  const codeA: number[] = [
    0x48, 0x85, 0xff,                   // 00: test rdi, rdi
    0x74, 0x09,                         // 03: jz 0x0e
    0x48, 0xff, 0xcf,                   // 05: dec rdi
    0xe8, ...le32(0x1100 - 0x100d),     // 08: call 0x1100 (end=0x0d)
    0xc3,                               // 0d: ret
    0xb8, 0x01, 0x00, 0x00, 0x00,       // 0e: mov eax, 1
    0xc3,                               // 13: ret
  ];
  // Routine B (larger frame: `sub rsp, 16` + 8 B return addr = 24 B) at 0x1100 calls A at 0x1000:
  const codeB: number[] = [
    0x48, 0x83, 0xec, 0x10,             // 00: sub rsp, 16
    0x48, 0x85, 0xff,                   // 04: test rdi, rdi
    0x74, 0x0d,                         // 07: jz 0x16
    0x48, 0xff, 0xcf,                   // 09: dec rdi
    0xe8, ...le32(0x1000 - 0x1111),     // 0c: call 0x1000 (end=0x1111)
    0x48, 0x83, 0xc4, 0x10,             // 11: add rsp, 16
    0xc3,                               // 15: ret
    0x31, 0xc0,                         // 16: xor eax, eax
    0x48, 0x83, 0xc4, 0x10,             // 18: add rsp, 16
    0xc3,                               // 1c: ret
  ];

  // (a) Asymmetric WITHOUT `frame_bytes` (max_depth = 4):
  //     B has single frame 24 B -> B.stack_bytes = 5 * 24 = 120 B.
  //     A has single frame 8 B -> DP(A, 4) = A(8) + B(24) + A(8) + B(24) + A(0) = 64 B (<= A.stack_bytes = 72 B < B's 120 B)!
  const cA = makeContract({
    id: "test/asym_a",
    target: "linux-x86_64",
    codeBytes: codeA.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4 }],
    stackBytes: 72,
    recursion: { measure_reg: "rdi", max_depth: 4 },
  });
  const cB = makeContract({
    id: "test/asym_b",
    target: "linux-x86_64",
    codeBytes: codeB.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4 }],
    stackBytes: 120,
    recursion: { measure_reg: "rdi", max_depth: 4 },
  });
  const resA = verifyLeaf(
    codeA,
    FUNC_V2_PROFILE,
    { callerRangeId: "asym_a", callerVa: 0x1000, targets: [{ rangeId: "asym_b", entryVa: 0x1100, allowedOffsets: [0], contract: cB, callees: ["asym_a"] }] },
    cA,
  );
  assert.equal(resA.ok, true, `A with smaller stack_bytes than B must verify: ${resA.code}: ${resA.message}`);
  assert.equal(resA.facts?.stackBytes, 64);

  const resB = verifyLeaf(
    codeB,
    FUNC_V2_PROFILE,
    { callerRangeId: "asym_b", callerVa: 0x1100, targets: [{ rangeId: "asym_a", entryVa: 0x1000, allowedOffsets: [0], contract: cA, callees: ["asym_b"] }] },
    cB,
  );
  assert.equal(resB.ok, true, `B with larger frame must verify: ${resB.code}: ${resB.message}`);

  // (b) Asymmetric WITH explicit `frame_bytes` (A: 8 B, B: 24 B, max_depth = 4):
  //     DP(A, 4) = 8 + 24 + 8 + 24 + 0 = 64 B; DP(B, 4) = 24 + 8 + 24 + 8 + 16 = 80 B!
  const cAF = makeContract({
    id: "test/asym_af",
    target: "linux-x86_64",
    codeBytes: codeA.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4 }],
    stackBytes: 64,
    recursion: { measure_reg: "rdi", max_depth: 4, frame_bytes: 8 },
  });
  const cBF = makeContract({
    id: "test/asym_bf",
    target: "linux-x86_64",
    codeBytes: codeB.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4 }],
    stackBytes: 80,
    recursion: { measure_reg: "rdi", max_depth: 4, frame_bytes: 24 },
  });
  const resAF = verifyLeaf(
    codeA,
    FUNC_V2_PROFILE,
    { callerRangeId: "asym_af", callerVa: 0x1000, targets: [{ rangeId: "asym_bf", entryVa: 0x1100, allowedOffsets: [0], contract: cBF, callees: ["asym_af"] }] },
    cAF,
  );
  assert.equal(resAF.ok, true, `${resAF.code}: ${resAF.message}`);
  assert.equal(resAF.facts?.stackBytes, 64);

  const resBF = verifyLeaf(
    codeB,
    FUNC_V2_PROFILE,
    { callerRangeId: "asym_bf", callerVa: 0x1100, targets: [{ rangeId: "asym_af", entryVa: 0x1000, allowedOffsets: [0], contract: cAF, callees: ["asym_bf"] }] },
    cBF,
  );
  assert.equal(resBF.ok, true, `${resBF.code}: ${resBF.message}`);
  assert.equal(resBF.facts?.stackBytes, 80);

  // (c) Negative: A under-declares `stack_bytes = 56 < 64` -> MUST fail closed with `stack-imbalance`!
  const cAUnder = makeContract({
    id: "test/asym_a_under",
    target: "linux-x86_64",
    codeBytes: codeA.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4 }],
    stackBytes: 56,
    recursion: { measure_reg: "rdi", max_depth: 4, frame_bytes: 8 },
  });
  const rUnder = verifyLeaf(
    codeA,
    FUNC_V2_PROFILE,
    { callerRangeId: "asym_a_under", callerVa: 0x1000, targets: [{ rangeId: "asym_bf", entryVa: 0x1100, allowedOffsets: [0], contract: cBF, callees: ["asym_a_under"] }] },
    cAUnder,
  );
  assert.equal(rUnder.ok, false);
  assert.equal(rUnder.code, "stack-imbalance");

  // (d) Negative: B under-declares `frame_bytes = 16 < actual 24` -> MUST fail closed with `stack-imbalance`!
  const cBLie = makeContract({
    id: "test/asym_b_lie",
    target: "linux-x86_64",
    codeBytes: codeB.length,
    params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4 }],
    stackBytes: 80,
    recursion: { measure_reg: "rdi", max_depth: 4, frame_bytes: 16 },
  });
  const rLie = verifyLeaf(
    codeB,
    FUNC_V2_PROFILE,
    { callerRangeId: "asym_b_lie", callerVa: 0x1100, targets: [{ rangeId: "asym_af", entryVa: 0x1000, allowedOffsets: [0], contract: cAF, callees: ["asym_b_lie"] }] },
    cBLie,
  );
  assert.equal(rLie.ok, false);
  assert.equal(rLie.code, "stack-imbalance");
});

// ---------------------------------------------------------------------------
// 6. RPO min-heap worklist convergence on deep diamond CFG
// ---------------------------------------------------------------------------

test("positive: RPO min-heap worklist converges linearly on 16-diamond CFG before recursive call", () => {
  // Build 16 sequential conditional diamonds (`test rsi, rsi; jz +3; add rax, 1; jmp +2; add rax, 2`)
  // before `test rdi, rdi; jz base; dec rdi; call self; ret; base: xor eax, eax; ret`.
  // A LIFO worklist visits joins 2^16 = 65536 times (exceeding maxSteps); RPO min-heap runs in O(n)!
  const bytes: number[] = [0x31, 0xc0]; // xor eax, eax
  for (let d = 0; d < 16; d++) {
    bytes.push(
      0x48, 0x85, 0xf6,       // test rsi, rsi  (3 B)
      0x74, 0x06,             // jz +6          (2 B) -> skips add(4B)+jmp(2B)
      0x48, 0x83, 0xc0, 0x01, // add rax, 1     (4 B)
      0xeb, 0x04,             // jmp +4         (2 B) -> skips add(4B)
      0x48, 0x83, 0xc0, 0x02, // add rax, 2     (4 B)
    );
  }
  const tailStart = bytes.length;
  bytes.push(
    0x48, 0x85, 0xff, // test rdi, rdi (+0)
    0x74, 0x09,       // jz +9 (+3 -> base at tailStart + 14)
    0x48, 0xff, 0xcf, // dec rdi (+5)
    0xe8, ...le32(-(tailStart + 13)), // call 0x00 (+8, end = tailStart + 13)
    0xc3,             // ret (+13)
    0x31, 0xc0,       // xor eax, eax (+14)
    0xc3,             // ret (+16)
  );

  const diamondC = makeContract({
    id: "test/rpo_diamonds",
    target: "linux-x86_64",
    codeBytes: bytes.length,
    params: [
      { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 },
      { reg: "rsi", name: "flag", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    stackBytes: 64,
    recursion: { measure_reg: "rdi", max_depth: 8 },
  });
  const res = verifyLeaf(
    bytes,
    FUNC_V2_PROFILE,
    { callerRangeId: "rpo_diamonds", callerVa: 0x1000, targets: [{ rangeId: "rpo_diamonds", entryVa: 0x1000, allowedOffsets: [0], contract: diamondC, callees: ["rpo_diamonds"] }] },
    diamondC,
  );
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.maxRecursionDepth, 8);
});
