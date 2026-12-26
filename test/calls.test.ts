import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runCli } from "./harness.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { applyCallContract, type CallTarget } from "../src/verify/calls.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { emptyFrame, noWritten, topVal, type FlowState, type RegVal } from "../src/verify/domain.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";

type VerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  facts: {
    bytes: number;
    instructions: number;
    loops: number;
    stackBytes: number;
    calleeSavedUsed: string[];
    branches: number;
    calls: number;
  } | null;
  oracle: { used: boolean; name: string | null; checked: number };
  offset: number | null;
  violatedInvariant: string | null;
};

const VALID_SHA = "sha256:" + "c".repeat(64);

function writeCallTable(table: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-calls-"));
  const file = join(dir, "targets.json");
  writeFileSync(file, JSON.stringify(table, null, 2), "utf8");
  return file;
}

function verifyWithCalls(
  hex: string,
  table: Record<string, unknown>,
  extraArgs: readonly string[] = [],
): { status: number; report: VerifyReport } {
  const file = writeCallTable(table);
  const result = runCli(["verify-leaf", "--hex", hex, "--calls", file, ...extraArgs]);
  return { status: result.status, report: JSON.parse(result.stdout) as VerifyReport };
}

function fnv1aContract(overrides?: Record<string, unknown>): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id: "core/fnv1a_64",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: 36,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "len",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_input_bytes",
        },
        {
          reg: "rdx",
          name: "seed",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_tracked",
        },
      ],
      returns: [
        {
          reg: "rax",
          name: "hash",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_tracked",
        },
      ],
      clobbers: ["rax", "rcx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "bounded_loop",
      max_iterations: { op: "param", reg: "rsi" },
    },
    ...overrides,
  };
}

function byteMulContract(): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id: "render/q16_mul",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: 15,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "r8", name: "a", kind: "int", width: 32, signed: false, min: 0, max: 255 },
        { reg: "r9", name: "b", kind: "int", width: 32, signed: false, min: 0, max: 255 },
      ],
      returns: [{ reg: "rax", name: "prod", kind: "int", width: 32, signed: false, min: 0, max: 65025 }],
      clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };
}

// Hand-authored caller bytes (VA 0x1000 -> call 0x1100):
// 0000: mov edx, 0x12345678; 0005: call +0xf6 (-> 0x1100); 000a: ret
const CALL_FNV1A = "ba 78 56 34 12 e8 f6 00 00 00 c3";

// Loop calling VA 0x1200 with preserved callee-saved rbx counter (caller VA 0x1000):
// push rbx; xor ebx,ebx; cmp rbx,rsi; jae done;
// loop: movzx r8d,byte [rdi+rbx]; mov r9d,r8d; call +0x1eb (-> 0x1200);
//       inc rbx; cmp rbx,rsi; jb loop;
// done: pop rbx; ret
const LOOP_CALL_RBX =
  "53 31 db 48 39 f3 73 15 44 0f b6 04 1f 45 89 c1 e8 eb 01 00 00 48 ff c3 48 39 f3 72 eb 5b c3";

// Same loop using caller-saved rcx (clobbered by callee!) as counter:
const LOOP_CALL_RCX =
  "31 c9 48 39 f1 73 15 44 0f b6 04 0f 45 89 c1 e8 ec 01 00 00 48 ff c1 48 39 f1 72 eb c3";

// Caller (VA 0x1000) calling parse_u64 (VA 0x1100) returning rdx in [0, rsi], then reading [rdi+rdx] if rdx < rsi:
// call +0xfb (-> 0x1100); cmp rdx, rsi; jae done; movzx eax, byte [rdi+rdx]; ret
const CALL_PARSE_AND_READ = "e8 fb 00 00 00 48 39 f2 73 04 0f b6 04 17 c3";

test("direct call rel32 to a pinned pure catalog routine verifies with dual decoder", () => {
  const { status, report } = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x1100, contract: fnv1aContract() }],
  });
  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.calls, 1);
  assert.equal(report.facts?.stackBytes, 8);
  assert.equal(report.oracle.used, true);
});

test("direct call inside a bounded loop certifies when induction register is preserved", () => {
  const { status, report } = verifyWithCalls(LOOP_CALL_RBX, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_q16_mul", entry_va: 0x1200, contract: byteMulContract() }],
  });
  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.loops, 1);
  assert.equal(report.facts?.calls, 1);
  assert.equal(report.facts?.stackBytes, 16);
});

test("rejects direct call inside a loop when callee clobbers the loop counter", () => {
  const { status, report } = verifyWithCalls(LOOP_CALL_RCX, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_q16_mul", entry_va: 0x1200, contract: byteMulContract() }],
  });
  assert.equal(status, 1);
  assert.equal(report.code, "non-monotone-back-edge");
});

test("postcondition max_param propagates length-relative bounds to caller", () => {
  const parseContract = fnv1aContract({
    id: "core/parse_u64",
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        { reg: "rax", name: "val", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
        {
          reg: "rdx",
          name: "consumed",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_input_bytes",
          max_param: "rsi",
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
  });
  const { status, report } = verifyWithCalls(CALL_PARSE_AND_READ, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_parse", entry_va: 0x1100, contract: parseContract }],
  });
  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.calls, 1);
});

test("postcondition max_param still narrows a full-width (profile.max_u64) return", () => {
  // parse_u64 returns val with `max: "profile.max_u64"` but declares `max_param: "rsi"`
  // for the value it can bound. The caller model must keep that parameter bound.
  const parseContract = fnv1aContract({
    id: "core/parse_u64",
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        {
          reg: "rdx",
          name: "consumed",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_u64",
          max_param: "rsi",
        },
        { reg: "rax", name: "val", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
      clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
  });
  const bounded = verifyWithCalls(CALL_PARSE_AND_READ, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_parse", entry_va: 0x1100, contract: parseContract }],
  });
  assert.equal(bounded.status, 0, bounded.report.message);
  assert.equal(bounded.report.ok, true);

  // Without max_param the same read must be rejected: nothing bounds the return.
  const unbounded = fnv1aContract({
    id: "core/parse_u64",
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        { reg: "rdx", name: "consumed", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
        { reg: "rax", name: "val", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
      clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
  });
  const rejected = verifyWithCalls(CALL_PARSE_AND_READ, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_parse", entry_va: 0x1100, contract: unbounded }],
  });
  assert.equal(rejected.status, 1);
  assert.equal(rejected.report.code, "illegal-memory-access");
});

test("rejects direct call in standalone verify-leaf with no call-target table", () => {
  const res = runCli(["verify-leaf", "--hex", CALL_FNV1A]);
  assert.equal(res.status, 1);
  const report = JSON.parse(res.stdout) as VerifyReport;
  assert.equal(report.code, "edge-out-of-range");
});

test("rejects indirect call (ff d0) and 16-bit prefixed call (66 e8)", () => {
  const indirect = runCli(["verify-leaf", "--hex", "ff d0 c3"]);
  assert.equal(indirect.status, 1);
  assert.equal((JSON.parse(indirect.stdout) as VerifyReport).code, "opcode-not-allowed");

  const call16 = runCli(["verify-leaf", "--hex", "66 e8 00 00 c3"]);
  assert.equal(call16.status, 1);
  assert.equal((JSON.parse(call16.stdout) as VerifyReport).code, "opcode-not-allowed");
});

test("rejects direct call targeting an unpinned VA or interior offset", () => {
  const unpinned = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x2000, contract: fnv1aContract() }],
  });
  assert.equal(unpinned.status, 1);
  assert.equal(unpinned.report.code, "edge-out-of-range");

  // Target spans [0x10fc, 0x1120); call lands at 0x1100 = +4 (not in allowed_entry_offsets [0])
  const interior = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x10fc, contract: fnv1aContract() }],
  });
  assert.equal(interior.status, 1);
  assert.equal(interior.report.code, "entry-into-interior");
});

test("rejects direct and mutual recursive call graphs with call-cycle", () => {
  const direct = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "range_main", entry_va: 0x1100, contract: fnv1aContract() }],
  });
  assert.equal(direct.status, 1);
  assert.equal(direct.report.code, "call-cycle");

  const mutual = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [
      { range_id: "helper_a", entry_va: 0x1100, contract: fnv1aContract(), callees: ["helper_b"] },
      { range_id: "helper_b", entry_va: 0x1200, contract: byteMulContract(), callees: ["range_main"] },
    ],
  });
  assert.equal(mutual.status, 1);
  assert.equal(mutual.report.code, "call-cycle");
});

test("rejects call whose side_effect_class exceeds profile capability", () => {
  const memWrite = fnv1aContract({
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
  });
  const { status, report } = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_write", entry_va: 0x1100, contract: memWrite }],
  });
  assert.equal(status, 1);
  assert.equal(report.code, "capability-denied");
});

test("rejects call when parameter precondition fails (bad pointer or out-of-range int)", () => {
  // Overwrite rdi with 0 before calling fnv1a (expects ptr in rdi):
  // xor edi, edi (2B); mov edx, 1 (5B); call +0xf4 (5B, next=0x0c -> 0x1100); ret
  const badPtr = "31 ff ba 01 00 00 00 e8 f4 00 00 00 c3";
  const r1 = verifyWithCalls(badPtr, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x1100, contract: fnv1aContract() }],
  });
  assert.equal(r1.status, 1);
  assert.equal(r1.report.code, "contract-precondition-failed");

  // Pass rdx = 500 when contract requires max 100:
  const tightSeed = fnv1aContract();
  const params = (tightSeed["abi"] as Record<string, unknown>)["params"] as Record<string, unknown>[];
  (params[2] as Record<string, unknown>)["max"] = 100;
  const r2 = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x1100, contract: tightSeed }],
  });
  assert.equal(r2.status, 1);
  assert.equal(r2.report.code, "contract-precondition-failed");
});

test("enforces stack_align=16 and stack_bytes budget across calls", () => {
  const alignedContract = fnv1aContract();
  (alignedContract["abi"] as Record<string, unknown>)["stack_align"] = 16;
  (alignedContract["abi"] as Record<string, unknown>)["stack_bytes"] = 16;

  // The host stub aligns stack_top to 16 and enters the leaf with `callq`, so the return
  // address is at [rsp] and rsp is 8 past a 16-byte boundary at entry: one 8-byte push
  // lands the call site on the boundary, and zero or two pushes do not.

  // mov edx,0x12345678 (5B); call +0xf6 (-> 0x1100, 5B); ret -- no push, rsp stays 8 past
  const noPush = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_aligned", entry_va: 0x1100, contract: alignedContract }],
  });
  assert.equal(noPush.status, 1);
  assert.equal(noPush.report.code, "stack-imbalance");

  // push rbx (8B -> on the boundary); mov edx,1 (5B); call +0xf5 (-> 0x1100); pop rbx; ret
  const onePush = "53 ba 01 00 00 00 e8 f5 00 00 00 5b c3";
  const aligned = verifyWithCalls(onePush, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_aligned", entry_va: 0x1100, contract: alignedContract }],
  });
  assert.equal(aligned.status, 0, aligned.report.message);
  assert.equal(aligned.report.facts?.stackBytes, 32);

  // push rbx; push rbp (16B -> 8 past the boundary); mov edx,1; call +0xf4 (-> 0x1100);
  // pop rbp; pop rbx; ret
  const twoPushes = "53 55 ba 01 00 00 00 e8 f4 00 00 00 5d 5b c3";
  const badAlign = verifyWithCalls(twoPushes, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_aligned", entry_va: 0x1100, contract: alignedContract }],
  });
  assert.equal(badAlign.status, 1);
  assert.equal(badAlign.report.code, "stack-imbalance");

  // Exceeds profile.maxStackBytes (64): callee wants 64 bytes (+8 return = 72 > 64)
  const hugeStack = fnv1aContract();
  (hugeStack["abi"] as Record<string, unknown>)["stack_bytes"] = 64;
  const overflow = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_big", entry_va: 0x1100, contract: hugeStack }],
  });
  assert.equal(overflow.status, 1);
  assert.equal(overflow.report.code, "stack-imbalance");
});

test("rejects a pointer parameter whose alignment the input buffer cannot prove", () => {
  // The host maps the input buffer at the end of a read-only run, so its base address
  // has no alignment the verifier may assume: a buffer-relative offset that happens to
  // be a multiple of `align` does not make the address itself `align`-aligned.
  for (const align of [2, 8]) {
    const demanding = fnv1aContract();
    const params = (demanding["abi"] as Record<string, unknown>)["params"] as Record<string, unknown>[];
    (params[0] as Record<string, unknown>)["align"] = align;
    const result = verifyWithCalls(CALL_FNV1A, {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_demanding", entry_va: 0x1100, contract: demanding }],
    });
    assert.equal(result.status, 1, `align ${String(align)}: ${result.report.message}`);
    assert.equal(result.report.code, "contract-precondition-failed", `align ${String(align)}`);
  }
});

test("enforces disjoint_pairs (accepts proven disjoint, rejects overlapping)", () => {
  const cmpPairContract = fnv1aContract({
    id: "core/memcmp_pair",
    abi: {
      params: [
        {
          reg: "rdi",
          name: "a",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "const", value: 1 },
          align: 1,
          nullable: false,
        },
        {
          reg: "rcx",
          name: "b",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "const", value: 1 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "diff", kind: "int", width: 32, signed: true, min: -255, max: 255 }],
      clobbers: ["rax", "r8", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rcx", "rdx", "rdi", "rsi", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [["rdi", "rcx"]],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line", max_iterations: null },
  });

  // cmp rsi, 2 (4B: 48 83 fe 02); jb +9 (2B: 72 09 -> 0x0f);
  // lea rcx, [rdi+1] (4B: 48 8d 4f 01); call +0xf1 (5B: e8 f1 00 00 00, next=0x0f -> 0x1100); ret (0x0f: c3)
  const disjointCall = "48 83 fe 02 72 09 48 8d 4f 01 e8 f1 00 00 00 c3";
  const ok = verifyWithCalls(disjointCall, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_cmp", entry_va: 0x1100, contract: cmpPairContract }],
  });
  assert.equal(ok.status, 0, ok.report.message);

  // Overlapping: mov rcx, rdi (3B: 48 89 f9); call +0xf2 (next=0x0e -> 0x1100); ret
  const overlapCall = "48 83 fe 02 72 08 48 89 f9 e8 f2 00 00 00 c3";
  const bad = verifyWithCalls(overlapCall, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_cmp", entry_va: 0x1100, contract: cmpPairContract }],
  });
  assert.equal(bad.status, 1);
  assert.equal(bad.report.code, "aliasing-unproven");
});

/** Returns a pointer into `buf` whose offset is the callee's choice, 1 byte proven. */
function interiorPtrContract(): Record<string, unknown> {
  return fnv1aContract({
    id: "core/find_byte",
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        {
          reg: "rax",
          name: "hit",
          kind: "ptr",
          region: "buf",
          span_bytes: { op: "const", value: 1 },
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    termination: { kind: "straight_line", max_iterations: null },
  });
}

test("pointer return is an unknown offset inside the region, readable only for its span", () => {
  const table = {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_find", entry_va: 0x1100, contract: interiorPtrContract() }],
  };

  // cmp rsi, 8 (4B); jb ret (2B -> 0x0f); call +0xf5 (5B, next=0x0b -> 0x1100);
  // movzx eax, byte [rax+7] (4B); ret
  // The callee's pointer may sit anywhere in buf, so the guard on the input length says
  // nothing about the byte 7 past it: the contract only proves 1 byte readable there.
  const pastSpan = "48 83 fe 08 72 09 e8 f5 00 00 00 0f b6 40 07 c3";
  const bad = verifyWithCalls(pastSpan, table);
  assert.equal(bad.status, 1);
  assert.equal(bad.report.code, "illegal-memory-access");

  // call +0xfb (5B, next=0x05 -> 0x1100); movzx eax, byte [rax] (3B); ret
  // A read inside the guaranteed span is still accepted.
  const inSpan = "e8 fb 00 00 00 0f b6 00 c3";
  const ok = verifyWithCalls(inSpan, table);
  assert.equal(ok.status, 0, ok.report.message);
  assert.equal(ok.report.facts?.calls, 1);
});

test("a call that preserves flags still drops facts about registers it writes", () => {
  const keepFlags = fnv1aContract({
    id: "core/count_above",
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [{ reg: "rax", name: "count", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
      clobbers: ["rax", "rcx", "rdx", "r8", "r9"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "r10", "r11", "flags"],
      stack_bytes: 0,
      stack_align: 8,
    },
    termination: { kind: "straight_line", max_iterations: null },
  });

  // cmp rsi, 4 (4B); jb ret (2B -> 0x18); mov eax, 1 (5B); cmp rax, 4 (4B);
  // jae ret (2B -> 0x18); call +0xea (5B, next=0x16 -> 0x1100); jb +1 (2B -> 0x19);
  // ret; movzx eax, byte [rdi+rax] (4B); ret
  // The pre-call `cmp rax, 4` no longer describes the value the callee returns in rax,
  // even though the callee preserves the flags, so the read cannot be bounded by it.
  const staleCmp = "48 83 fe 04 72 12 b8 01 00 00 00 48 83 f8 04 73 07 e8 ea 00 00 00 72 01 c3 0f b6 04 07 c3";
  const res = verifyWithCalls(staleCmp, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_count", entry_va: 0x1100, contract: keepFlags }],
  });
  assert.equal(res.status, 1);
  assert.equal(res.report.code, "illegal-memory-access");
});

test("clobbered pointer register cannot be dereferenced after call", () => {
  const clobberRdi = fnv1aContract();
  (clobberRdi["abi"] as Record<string, unknown>)["clobbers"] = ["rax", "rcx", "rdi", "r8", "r9", "flags"];
  (clobberRdi["abi"] as Record<string, unknown>)["preserves"] = [
    "rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rsi", "rdx", "r10", "r11",
  ];
  // cmp rsi, 1 (4B); jb +13 (2B -> 0x13); mov edx, 1 (5B); call +0xf0 (5B, next=0x10 -> 0x1100); movzx eax, byte [rdi] (3B: 0f b6 07); ret
  const derefAfter = "48 83 fe 01 72 0d ba 01 00 00 00 e8 f0 00 00 00 0f b6 07 c3";
  const res = verifyWithCalls(derefAfter, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_clob", entry_va: 0x1100, contract: clobberRdi }],
  });
  assert.equal(res.status, 1);
  assert.equal(res.report.code, "illegal-memory-access");
});

test("call table allowed_offsets cannot admit an offset excluded by contract.allowed_entry_offsets", () => {
  // Contract allows only offset [0]; call table tries to widen allowed_offsets to [0, 4].
  const res = verifyWithCalls(CALL_FNV1A, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [
      {
        range_id: "cat_fnv1a",
        entry_va: 0x10fc,
        allowed_offsets: [0, 4],
        contract: fnv1aContract(),
      },
    ],
  });
  assert.equal(res.status, 1);
  assert.equal(res.report.code, "contract-violation");
});

test("a 64-bit integer return whose maximum exceeds MAX_TRACKED becomes unknown rather than clamping", () => {
  const bigLiteral = fnv1aContract({
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        { reg: "rax", name: "big", kind: "int", width: 64, signed: false, min: 0, max: 0x100000000 },
      ],
      clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
  });

  // cmp rsi, 4 (4B); jb ret (2B -> 0x15); call +0xf5 (5B, next=0x0b -> 0x1100);
  // cmp eax, 4 (3B: 83 f8 04); jae ret (2B: 73 04 -> 0x14); movzx eax, byte [rdi+rax] (4B: 0f b6 04 07); ret
  // A 32-bit `cmp eax, 4` would only bound the 64-bit `rax` if `rax` were falsely clamped to <= 0xffffffff!
  const narrowCmpAfter64Ret = "48 83 fe 04 72 0e e8 f5 00 00 00 83 f8 04 73 04 0f b6 04 07 c3";
  const r1 = verifyWithCalls(narrowCmpAfter64Ret, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_big", entry_va: 0x1100, contract: bigLiteral }],
  });
  assert.equal(r1.status, 1);
  assert.equal(r1.report.code, "illegal-memory-access");

  // Same check for an unbounded 64-bit return using `max: "profile.max_tracked"` (like core/fnv1a_64):
  // cmp rsi, 4 (4B); jb ret (2B -> 0x19); mov edx, 1 (5B); call +0xf0 (5B, next=0x10 -> 0x1100);
  // cmp eax, 4 (3B); jae ret (2B); movzx eax, byte [rdi+rax] (4B); ret
  const narrowCmpAfterFnv = "48 83 fe 04 72 13 ba 01 00 00 00 e8 f0 00 00 00 83 f8 04 73 04 0f b6 04 07 c3";
  const r2 = verifyWithCalls(narrowCmpAfterFnv, {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x1100, contract: fnv1aContract() }],
  });
  assert.equal(r2.status, 1);
  assert.equal(r2.report.code, "illegal-memory-access");
});

test("security regression: rodata-return synthetic regions are interned, pruned when dead, and capped at 32", () => {
  const makeRoTarget = (spanBytes: number): CallTarget => {
    const contract: RoutineContract = {
      schema: "zerolang-contract-v1",
      id: `test/ro_ret_${String(spanBytes)}`,
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: LEAF_PROFILE.id,
      verification_mode: "self_verified",
      code_sha256: "0".repeat(64),
      code_bytes: 16,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [],
        returns: [
          {
            name: "out",
            reg: "rax",
            kind: "ptr",
            region: "rodata",
            nullable: false,
            span_bytes: { op: "const", value: spanBytes },
          },
        ],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
        preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [],
        writes_only_declared_params: true,
      },
      termination: {
        kind: "straight_line",
        max_iterations: null,
      },
    };
    return { rangeId: `cat_ro_${String(spanBytes)}`, entryVa: 0x1100, allowedOffsets: [0], contract, callees: [] };
  };

  const makeEntry = (): FlowState => {
    const regs: RegVal[] = [];
    for (let i = 0; i < 16; i++) regs.push(topVal());
    return {
      regs,
      lenLo: 0,
      lenHi: 1024,
      lengthRegion: "buf",
      regions: [],
      frame: emptyFrame("mod16_8"),
      flags: null,
      written: noWritten(16),
    };
  };

  const dec = decodeLeaf([0xe8, 0x00, 0x00, 0x00, 0x00]);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const callInsn = dec.insns[0]!;

  // 1. 120 sequential calls with distinct return lengths prune dead synthetic regions on every step!
  let st = makeEntry();
  for (let i = 0; i < 120; i++) {
    const res = applyCallContract(st, callInsn, makeRoTarget(16 + i), LEAF_PROFILE);
    assert.equal(res.ok, true);
    if (!res.ok) return;
    st = res.state;
    const synthCount = st.regions.filter((r) => r.id.startsWith("rodata#ret_")).length;
    assert.ok(synthCount <= 1, `expected <= 1 live synthetic rodata region at step ${i}, got ${synthCount}`);
  }

  // 2. Simultaneously live distinct synthetic regions are capped at 16 (17th fails closed to topVal)!
  let capState = makeEntry();
  for (let i = 0; i < 20; i++) {
    const res = applyCallContract(capState, callInsn, makeRoTarget(64 + i), LEAF_PROFILE);
    assert.equal(res.ok, true);
    if (!res.ok) return;
    capState = res.state;
    const raxVal = capState.regs[0]!;
    if (i < 16) {
      assert.equal(raxVal.tag, "ptr", `call ${i} within 16-region cap must return ptr`);
    } else {
      assert.equal(raxVal.tag, "top", `call ${i} above 16-region cap must fail closed to top`);
    }
    capState.frame.slots.set(-(i + 1) * 8, { kind: "spill", value: raxVal });
  }
  const finalSynth = capState.regions.filter((r) => r.id.startsWith("rodata#ret_")).length;
  assert.equal(finalSynth, 16, "synthetic rodata region count must stay capped at 16");

  // 3. Review fix (r5059190003): a returned synthetic rodata-return pointer stored ONLY in an
  //    initialized foreign-ABI caller stack slot (`frame.callerSlots`) MUST NOT be pruned by a
  //    subsequent call!
  const csEntry = makeEntry();
  const rCs1 = applyCallContract(csEntry, callInsn, makeRoTarget(48), LEAF_PROFILE);
  assert.equal(rCs1.ok, true);
  if (!rCs1.ok) return;
  const retPtr = rCs1.state.regs[0]!;
  assert.equal(retPtr.tag, "ptr");
  rCs1.state.frame.callerSlots = new Map([[8, { initialized: true, value: retPtr }]]);
  rCs1.state.regs[0] = { tag: "top" };
    const rCs2 = applyCallContract(rCs1.state, callInsn, makeRoTarget(16), LEAF_PROFILE);
  assert.equal(rCs2.ok, true);
  if (!rCs2.ok) return;
  assert.equal(
    rCs2.state.regions.some((r) => r.id === "rodata#ret_48"),
    true,
    "synthetic rodata#ret_48 region referenced only by an initialized frame.callerSlots entry must survive pruning",
  );

  // 4. Security regression (PR #1015): when the 16-region synthetic rodata cap is hit AND the
  //    caller already has its own `"rodata"` region parameter, a 17th zero-arg static rodata
  //    return MUST stay `top` (NEVER fall back to the caller's `"rodata"` region identity!).
  let roCapState = makeEntry();
  roCapState = {
    ...roCapState,
    regions: [
      ...roCapState.regions,
      { id: "rodata", lenLo: 128, lenHi: 128, writable: false, related: false, drivers: [], baseAlign: 8 },
    ],
  };
  for (let i = 0; i < 17; i++) {
    const res = applyCallContract(roCapState, callInsn, makeRoTarget(128 + i), LEAF_PROFILE);
    assert.equal(res.ok, true);
    if (!res.ok) return;
    roCapState = res.state;
    const raxVal = roCapState.regs[0]!;
    if (i < 16) {
      assert.equal(raxVal.tag, "ptr");
      roCapState.frame.slots.set(-(i + 1) * 8, { kind: "spill", value: raxVal });
    } else {
      assert.equal(
        raxVal.tag,
        "top",
        "17th static rodata return past 16-region cap must remain top and NOT inherit caller's 'rodata' region",
      );
    }
  }
});
