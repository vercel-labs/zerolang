import { test } from "node:test";
import assert from "node:assert/strict";

import { parseJson } from "../src/catalog/json.ts";
import type { JsonObject } from "../src/catalog/json.ts";
import { parseCallContext, type CallContext } from "../src/verify/calls.ts";
import {
  emptyFrame,
  equalState,
  intVal,
  joinState,
  topVal,
  widenState,
  type FlowState,
  type RegVal,
} from "../src/verify/domain.ts";
import { verifyLeaf, type VerifyResult } from "../src/verify/index.ts";
import { LEAF_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

// Hand-authored bytes. Nothing here is produced by an assembler.

const VALID_SHA = "sha256:" + "c".repeat(64);

function bytesOf(hex: string): number[] {
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `fixture does not parse: ${hex}`);
  return (parsed as { ok: true; bytes: number[] }).bytes;
}

function callContext(raw: unknown): CallContext {
  const tree = parseJson(JSON.stringify(raw));
  assert.equal(tree.ok, true, "call target table is not JSON");
  const parsed = parseCallContext((tree as { ok: true; value: JsonObject }).value, null);
  assert.equal(parsed.ok, true, parsed.ok === false ? parsed.message : "");
  return (parsed as { ok: true; context: CallContext }).context;
}

function verifyWith(hex: string, profile = SIMD_PROFILE, calls: CallContext | null = null): VerifyResult {
  return verifyLeaf(bytesOf(hex), profile, calls);
}

/**
 * A pure callee whose contract asks for a 16-byte aligned call site and a 16-byte frame
 * of its own, so a caller can prove both the alignment and the stack budget.
 */
function alignedCallee(stackBytes: number): Record<string, unknown> {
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
        { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        { reg: "rdx", name: "seed", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
      ],
      returns: [
        { reg: "rax", name: "hash", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
      ],
      clobbers: ["rax", "rcx", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10", "r11", "rsp"],
      stack_bytes: stackBytes,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded_loop", max_iterations: { op: "param", reg: "rsi" } },
  };
}

function callTable(stackBytes: number): CallContext {
  return callContext({
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_aligned", entry_va: 0x1100, contract: alignedCallee(stackBytes) }],
  });
}

// sub rsp,0x10; mov [rsp],rdi; mov rax,[rsp]; test rsi,rsi; jz +2; mov cl,[rax]; add rsp,0x10; ret
const SPILL_AND_RELOAD = "48 83 ec 10 48 89 3c 24 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 c3";

// The same program, but the reload writes eax: a 32-bit reload does not hand back a pointer.
const SPILL_AND_NARROW_RELOAD = "48 83 ec 10 48 89 3c 24 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 c3";

// sub rsp,0x10; mov [rsp+8],rdi; mov rax,[rsp+8]; test rsi,rsi; jz +2; mov cl,[rax]; add rsp,0x10; ret
const SPILL_IN_HIGH_SLOT = "48 83 ec 10 48 89 7c 24 08 48 8b 44 24 08 48 85 f6 74 02 8a 08 48 83 c4 10 c3";

// push rbx; sub rsp,0x10; mov [rsp],rdi; mov rax,[rsp]; test rsi,rsi; jz +2; mov cl,[rax];
// add rsp,0x10; pop rbx; ret
const SPILL_ABOVE_SAVED_REGISTER =
  "53 48 83 ec 10 48 89 3c 24 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 5b c3";

// xor edx,edx; sub rsp,0x10; mov [rsp],rdi; loop: cmp rdx,rsi; jae done; mov rax,[rsp];
// inc rdx; jmp loop; done: add rsp,0x10; ret
const LOOP_WITH_SPILL =
  "31 d2 48 83 ec 10 48 89 3c 24 48 39 f2 73 09 48 8b 04 24 48 ff c2 eb f2 48 83 c4 10 c3";

// push rbx; mov [rsp-8],rdi; mov rax,[rsp-8]; pop rbx; ret
const RED_ZONE_SPILL = "53 48 89 7c 24 f8 48 8b 44 24 f8 5b c3";

// sub rsp,8; mov edx,1; call +0xf2 (-> 0x1100); add rsp,8; ret
const ALIGNED_CALL = "48 83 ec 08 ba 01 00 00 00 e8 f2 00 00 00 48 83 c4 08 c3";

// sub rsp,0x10; mov edx,1; call +0xf2 (-> 0x1100); add rsp,0x10; ret
const MISALIGNED_CALL = "48 83 ec 10 ba 01 00 00 00 e8 f2 00 00 00 48 83 c4 10 c3";

// mov edx,1; call +0xf6 (-> 0x1100); ret: a frame of 24 bytes is the only alignment.
const CALL_WITH_ODD_FRAME = "48 83 ec 18 ba 01 00 00 00 e8 f2 00 00 00 48 83 c4 18 c3";

test("a local frame holds a spilled pointer and reloads it with its bounds", () => {
  const report = verifyWith(SPILL_AND_RELOAD);
  assert.equal(report.ok, true, report.message);
  assert.equal(report.facts?.stackBytes, 16);

  const high = verifyWith(SPILL_IN_HIGH_SLOT);
  assert.equal(high.ok, true, high.message);

  const aboveSaved = verifyWith(SPILL_ABOVE_SAVED_REGISTER);
  assert.equal(aboveSaved.ok, true, aboveSaved.message);
  assert.equal(aboveSaved.facts?.stackBytes, 24);
  assert.deepEqual(aboveSaved.facts?.calleeSavedUsed, ["rbx"]);
});

test("a spilled value keeps its bounds across a whole-eight-byte reload only", () => {
  const narrow = verifyWith(SPILL_AND_NARROW_RELOAD);
  assert.equal(narrow.ok, false);
  assert.equal(narrow.code, "illegal-memory-access");
  assert.equal(narrow.offset, 16);
  assert.match(narrow.message, /not a proven pointer/);
});

test("a frame inside a loop keeps its slots when the stored value does not change", () => {
  const report = verifyWith(LOOP_WITH_SPILL);
  assert.equal(report.ok, true, report.message);
  assert.equal(report.facts?.loops, 1);
});

test("a leaf spills into its red zone and restores the saved register", () => {
  const report = verifyWith(RED_ZONE_SPILL, LEAF_PROFILE);
  assert.equal(report.ok, true, report.message);
  assert.equal(report.facts?.stackBytes, 8);
});

test("a frame reaches the callee on a 16-byte boundary and fails off one", () => {
  const calls = callTable(16);

  const aligned = verifyWith(ALIGNED_CALL, SIMD_PROFILE, calls);
  assert.equal(aligned.ok, true, aligned.message);
  assert.equal(aligned.facts?.stackBytes, 32);

  const misaligned = verifyWith(MISALIGNED_CALL, SIMD_PROFILE, calls);
  assert.equal(misaligned.ok, false);
  assert.equal(misaligned.code, "stack-imbalance");
  assert.equal(misaligned.offset, 9);
  assert.match(misaligned.message, /16-byte stack alignment/);

  const odd = verifyWith(CALL_WITH_ODD_FRAME, SIMD_PROFILE, calls);
  assert.equal(odd.ok, true, odd.message);

  const overBudget = verifyWith(ALIGNED_CALL, SIMD_PROFILE, callTable(512));
  assert.equal(overBudget.ok, false);
  assert.equal(overBudget.code, "stack-imbalance");
  assert.match(overBudget.message, /stack bytes/);
});

const FRAME_NEGATIVE: { name: string; hex: string; code: string; offset: number; message: RegExp }[] = [
  {
    name: "a stack pointer moved by a register",
    hex: "48 29 cc c3",
    code: "stack-imbalance",
    offset: 0,
    message: /rsp may only change/,
  },
  {
    name: "a frame allocation that is not a multiple of eight",
    hex: "48 83 ec 0c 48 83 c4 0c c3",
    code: "stack-imbalance",
    offset: 0,
    message: /rsp may only change/,
  },
  {
    name: "a release past the pushed registers",
    hex: "53 48 83 c4 08 5b c3",
    code: "stack-imbalance",
    offset: 1,
    message: /moves rsp above the registers/,
  },
  {
    name: "a read of the return address through the frame",
    hex: "48 83 ec 10 48 8b 44 24 10 48 83 c4 10 c3",
    code: "illegal-memory-access",
    offset: 4,
    message: /return address/,
  },
  {
    name: "a write past the frame into the caller's frame",
    hex: "48 83 ec 10 48 89 7c 24 20 48 83 c4 10 c3",
    code: "illegal-memory-access",
    offset: 4,
    message: /return address/,
  },
  {
    name: "a store over a saved callee-saved register",
    hex: "53 48 89 1c 24 5b c3",
    code: "illegal-memory-access",
    offset: 1,
    message: /overlaps rbx/,
  },
  {
    name: "a read over a saved callee-saved register",
    hex: "53 0f b6 04 24 5b c3",
    code: "illegal-memory-access",
    offset: 1,
    message: /overlaps rbx/,
  },
  {
    name: "a sixteen-byte read that straddles the saved register and the red zone",
    hex: "53 0f 28 44 24 f8 5b c3",
    code: "illegal-memory-access",
    offset: 1,
    message: /frame this routine allocated/,
  },
  {
    name: "a frame the routine never releases",
    hex: "48 83 ec 10 c3",
    code: "stack-imbalance",
    offset: 4,
    message: /local frame/,
  },
  {
    name: "two branches that allocate different frames",
    hex: "48 85 f6 74 0a 48 83 ec 08 48 83 c4 08 eb 02 90 90 c3",
    code: "stack-imbalance",
    offset: 17,
    message: /different frames/,
  },
  {
    name: "a frame larger than the profile allows",
    hex: "48 81 ec 10 02 00 00 48 81 c4 10 02 00 00 c3",
    code: "stack-imbalance",
    offset: 0,
    message: /allows 512 bytes of frame/,
  },
];

for (const item of FRAME_NEGATIVE) {
  test(`the frame rule refuses ${item.name}`, () => {
    const report = verifyWith(item.hex);
    assert.equal(report.ok, false);
    assert.equal(report.code, item.code);
    assert.equal(report.offset, item.offset);
    assert.match(report.message, item.message);
  });
}

test("a leaf profile without a local frame refuses every explicit allocation", () => {
  const report = verifyWith("48 83 ec 08 48 83 c4 08 c3", LEAF_PROFILE);
  assert.equal(report.ok, false);
  assert.equal(report.code, "stack-imbalance");
  assert.equal(report.offset, 0);
  assert.match(report.message, /zerolang-leaf-v1/);
});

function stateAt(depth: number, allocated: number, pushes: number): FlowState {
  const regs: RegVal[] = [];
  for (let i = 0; i < 16; i++) {
    regs.push(topVal());
  }
  const frame = emptyFrame();
  frame.rspOffset = depth;
  frame.frameAlloc = allocated;
  frame.pushes = pushes;
  return {
    regs,
    lenLo: 0,
    lenHi: 4096,
    lengthRegion: "buf",
    regions: [],
    frame,
    flags: null,
  };
}

test("a join refuses frames that sit at different depths or extents", () => {
  const left = stateAt(8, 8, 1);
  const deeper = stateAt(16, 16, 1);
  assert.equal(joinState(left, deeper), null);

  const wider = stateAt(8, 16, 1);
  assert.equal(joinState(left, wider), null);
  assert.equal(widenState(left, wider), null);

  const same = stateAt(8, 8, 1);
  const joined = joinState(left, same);
  assert.notEqual(joined, null);
  assert.equal(joined === null ? false : equalState(joined, left), true);
});

test("a join keeps the tighter value in a slot both paths wrote", () => {
  const left = stateAt(8, 8, 0);
  const right = stateAt(8, 8, 0);
  left.frame.slots.set(8, { kind: "spill", value: intVal(1, 4, null, null) });
  right.frame.slots.set(8, { kind: "spill", value: intVal(3, 9, null, null) });

  const joined = joinState(left, right);
  assert.notEqual(joined, null);
  const slot = joined === null ? undefined : joined.frame.slots.get(8);
  assert.deepEqual(slot, { kind: "spill", value: intVal(1, 9, null, null) });
});

test("a join refuses a slot one path still holds a saved register in", () => {
  const left = stateAt(8, 8, 1);
  const right = stateAt(8, 8, 1);
  left.frame.slots.set(8, { kind: "savedReg", origReg: "rbx" });
  right.frame.slots.set(8, { kind: "local" });
  assert.equal(joinState(left, right), null);
});
