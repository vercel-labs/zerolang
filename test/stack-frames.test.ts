import { test } from "node:test";
import assert from "node:assert/strict";

import { parseJson } from "../src/catalog/json.ts";
import type { JsonObject } from "../src/catalog/json.ts";
import { parseCallContext, type CallContext } from "../src/verify/calls.ts";
import {
  MAX_TRACKED_SPILL_SLOTS,
  emptyFrame,
  equalState,
  frameLeq,
  intVal,
  joinState,
  noWritten,
  readFrameSpillInterval,
  regIndex,
  setFrameSavedRegSlot,
  setFrameSpillInterval,
  topVal,
  widenState,
  type FlowState,
  type RegVal,
} from "../src/verify/domain.ts";
import { verifyLeaf, type VerifyResult } from "../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE } from "../src/verify/isa-arm64.ts";
import { LEAF_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
import {
  clobberGenericSpillsBelowRsp,
  invalidateGenericSpillIntervals,
  readGenericSpillInterval,
  setGenericSpillInterval,
  type ByteIntervalSpill,
} from "../src/verify/stack-slots.ts";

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
    name: "two branches that reach a merge at different live rsp depths",
    hex: "48 85 f6 74 04 48 83 ec 08 31 c0 c3",
    code: "stack-imbalance",
    offset: 9,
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
    written: noWritten(regs.length),
  };
}

test("a join refuses different live rsp depths and joins high-water frameAlloc via Math.max", () => {
  const left = stateAt(8, 8, 1);
  const deeper = stateAt(16, 16, 1);
  assert.equal(joinState(left, deeper), null);
  assert.equal(widenState(left, deeper), null);

  const wider = stateAt(8, 16, 1);
  const joinedWider = joinState(left, wider);
  assert.notEqual(joinedWider, null);
  assert.equal(joinedWider?.frame.rspOffset, 8);
  assert.equal(joinedWider?.frame.frameAlloc, 16);
  assert.equal(frameLeq(left.frame, joinedWider!.frame), true);
  assert.equal(frameLeq(joinedWider!.frame, left.frame), false);

  const widenedWider = widenState(left, wider);
  assert.notEqual(widenedWider, null);
  assert.equal(widenedWider?.frame.rspOffset, 8);
  assert.equal(widenedWider?.frame.frameAlloc, 16);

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
  left.frame.slots.set(8, { kind: "savedReg", origReg: regIndex("rbx") });
  right.frame.slots.set(8, { kind: "local" });
  assert.equal(joinState(left, right), null);
});

// mov rax,rdi ; xchg rax,rcx ; test rsi,rsi ; jz +2 ; mov dl,[rax] ; ret
const XCHG_OVER_POINTER = "48 89 f8 48 87 c8 48 85 f6 74 02 8a 10 c3";

// The same program without the exchange, so rax is still the input buffer.
const POINTER_WITHOUT_XCHG = "48 89 f8 48 85 f6 74 02 8a 10 c3";

// mov rax,rdi ; imul ecx ; test rsi,rsi ; jz +2 ; mov dl,[rax] ; ret
const IMUL_OVER_POINTER = "48 89 f8 f7 e9 48 85 f6 74 02 8a 10 c3";

// The byte form writes ax alone, and ax is still part of rax.
const IMUL_BYTE_OVER_POINTER = "48 89 f8 f6 e9 48 85 f6 74 02 8a 10 c3";

test("the one-operand imul drops the facts of every register it writes", () => {
  const control = verifyWith(POINTER_WITHOUT_XCHG);
  assert.equal(control.ok, true, control.message);

  // The multiply leaves the product in rax, so the pointer it held is gone.
  const wide = verifyWith(IMUL_OVER_POINTER);
  assert.equal(wide.ok, false);
  assert.equal(wide.code, "illegal-memory-access");
  assert.equal(wide.offset, 10);
  assert.match(wide.message, /not a proven pointer/);

  const byte = verifyWith(IMUL_BYTE_OVER_POINTER);
  assert.equal(byte.ok, false);
  assert.equal(byte.code, "illegal-memory-access");
  assert.equal(byte.offset, 10);
  assert.match(byte.message, /not a proven pointer/);
});

// The two-operand form names a destination, so it clears that register alone:
// mov rax,rdi ; mov ecx,0 ; imul ecx,ecx ; test rsi,rsi ; jz +2 ; mov dl,[rax] ; ret
test("the two-operand imul leaves the registers it does not name alone", () => {
  const report = verifyWith("48 89 f8 b9 00 00 00 00 0f af c9 48 85 f6 74 02 8a 10 c3");
  assert.equal(report.ok, true, report.message);
});

test("an instruction the transfer does not model drops the facts of what it writes", () => {
  const control = verifyWith(POINTER_WITHOUT_XCHG);
  assert.equal(control.ok, true, control.message);

  // The exchange moves rcx into rax, so the load cannot be placed in the buffer.
  const stale = verifyWith(XCHG_OVER_POINTER);
  assert.equal(stale.ok, false);
  assert.equal(stale.code, "illegal-memory-access");
  assert.equal(stale.offset, 11);
  assert.match(stale.message, /not a proven pointer/);
});

// sub rsp,0x18 ; mov [rsp],rdi ; add rsp,0x10 ; mov edx,1 ; call +0xea ;
// mov rax,[rsp-16] ; test rsi,rsi ; jz +2 ; mov cl,[rax] ; add rsp,8 ; ret
const CALL_OVER_RED_ZONE_SPILL =
  "48 83 ec 18 48 89 3c 24 48 83 c4 10 ba 01 00 00 00 e8 ea 00 00 00 48 8b 44 24 f0 48 85 f6 74 02 8a 08 48 83 c4 08 c3";

// The same spill reloaded while it is still inside the live frame.
const RELOAD_IN_LIVE_FRAME = "48 83 ec 18 48 89 3c 24 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 18 c3";

test("a call drops the frame slots below the stack pointer", () => {
  const control = verifyWith(RELOAD_IN_LIVE_FRAME);
  assert.equal(control.ok, true, control.message);

  // The call writes its return address below rsp, so the reload cannot prove a pointer.
  const stale = verifyWith(CALL_OVER_RED_ZONE_SPILL, SIMD_PROFILE, callTable(16));
  assert.equal(stale.ok, false);
  assert.equal(stale.code, "illegal-memory-access");
  assert.equal(stale.offset, 32);
  assert.match(stale.message, /not a proven pointer/);
});

// sub rsp,0x100 ; add rsp,0x100 ; mov [rsp-136],rdi ; ret
const RELEASED_FRAME_STORE = "48 81 ec 00 01 00 00 48 81 c4 00 01 00 00 48 89 bc 24 78 ff ff ff c3";

test("the frame rule refuses memory past the red zone once the frame is released", () => {
  // The store sits 136 bytes below the current rsp: the frame it was allocated in is
  // gone, and the red zone ends at 128, so the store reaches the caller's frame.
  const report = verifyWith(RELEASED_FRAME_STORE);
  assert.equal(report.ok, false);
  assert.equal(report.code, "illegal-memory-access");
  assert.equal(report.offset, 14);
  assert.match(report.message, /below the 128-byte red zone/);
});

// sub rsp,8 ; add rsp,8 ; mov edx,1 ; call +0xee ; ret
const CALL_AFTER_RELEASE = "48 83 ec 08 48 83 c4 08 ba 01 00 00 00 e8 ee 00 00 00 c3";

test("a call is aligned against the depth rsp sits at, not the peak the frame reached", () => {
  // rsp is back at the entry depth, which is 8 bytes off a 16-byte boundary at the call,
  // even though the frame once reached 8 bytes.
  const report = verifyWith(CALL_AFTER_RELEASE, SIMD_PROFILE, callTable(16));
  assert.equal(report.ok, false);
  assert.equal(report.code, "stack-imbalance");
  assert.equal(report.offset, 13);
  assert.match(report.message, /16-byte stack alignment/);
});

// push rbx ; push rbp ; mov byte [rsp+7],1 ; pop rbp ; pop rbx ; ret
const BYTE_STORE_OVER_SAVED = "53 55 c6 44 24 07 01 5d 5b c3";

test("a partial store over a pushed saved register is refused as overlapping that saved slot", () => {
  const report = assertShadowMatches("byte-store-over-saved", BYTE_STORE_OVER_SAVED, SIMD_PROFILE);
  assert.equal(report.ok, false);
  assert.equal(report.code, "illegal-memory-access");
  assert.equal(report.offset, 2);
  assert.match(report.message, /overlaps rbp/);
});

test("a partial store clobbers the whole local-frame spill slot a saved register sits in", () => {
  // sub rsp,16 ; mov [rsp],rbp ; mov byte [rsp+7],1 ; mov rbp,[rsp] ; add rsp,16 ; ret
  const PARTIAL_STORE_OVER_SPILLED_SAVED =
    "48 83 ec 10 48 89 2c 24 c6 44 24 07 01 48 8b 2c 24 48 83 c4 10 c3";
  const report = assertShadowMatches(
    "partial-store-over-spilled-saved",
    PARTIAL_STORE_OVER_SPILLED_SAVED,
    SIMD_PROFILE,
  );
  assert.equal(report.ok, false);
  assert.equal(report.code, "stack-imbalance");
  assert.equal(report.offset, 21);
  assert.match(report.message, /rbp is not restored/);
});

// sub rsp,16 ; lea rax,[rdi+15] ; mov [rsp],rax ; inc rsi ; mov rax,[rsp] ; cmp rsi,17 ;
// jne +3 ; mov cx,[rax] ; add rsp,16 ; ret
const SPILLED_POINTER_TWO_BYTE_LOAD =
  "48 83 ec 10 48 8d 47 0f 48 89 04 24 48 ff c6 48 8b 04 24 48 83 fe 11 75 03 66 8b 08 48 83 c4 10 c3";

// The same program reading one byte, which the last byte of a 16-byte buffer holds.
const SPILLED_POINTER_ONE_BYTE_LOAD =
  "48 83 ec 10 48 8d 47 0f 48 89 04 24 48 ff c6 48 8b 04 24 48 83 fe 11 75 02 8a 08 48 83 c4 10 c3";

test("a spilled pointer carries its joint relation with the counter across a reload", () => {
  const oneByte = verifyWith(SPILLED_POINTER_ONE_BYTE_LOAD);
  assert.equal(oneByte.ok, true, oneByte.message);

  // The counter moved, so the spilled relation moved with it: two bytes at the last byte
  // of the buffer would reach past it.
  const twoBytes = verifyWith(SPILLED_POINTER_TWO_BYTE_LOAD);
  assert.equal(twoBytes.ok, false);
  assert.equal(twoBytes.code, "illegal-memory-access");
  assert.equal(twoBytes.offset, 25);
  assert.match(twoBytes.message, /bounded at 16/);
});

test("popping through an active local frame is refused", () => {
  // push rdi; sub rsp, 8; mov [rsp], rax; pop rdi; add rsp, 8; ret
  const hex = "57 48 83 ec 08 48 89 04 24 5f 48 83 c4 08 c3";
  const result = verifyWith(hex);
  assert.equal(result.ok, false, "pop through active local frame must be refused");
  assert.equal(result.code, "stack-imbalance");
});

function assertShadowMatches(
  id: string,
  hex: string,
  profile = SIMD_PROFILE,
  calls: CallContext | null = null,
): VerifyResult {
  const bytes = bytesOf(hex);
  const sh = verifyLeafShadow(id, bytes, profile, calls, null);
  assert.equal(
    sh.diff,
    null,
    sh.diff === null
      ? ""
      : `${id}: old=(${String(sh.diff.oldOk)}:${sh.diff.oldCode} "${sh.diff.oldMessage}") vs ir=(${String(sh.diff.irOk)}:${sh.diff.irCode} "${sh.diff.irMessage}")`,
  );
  return sh.oldResult;
}

test("pushes are bounded solely by profile.maxFrameBytes rather than a 6-push ceiling", () => {
  // 8 callee-saved pushes (64 B = LEAF_PROFILE maxFrameBytes):
  // push rbx,rbp,r12,r13,r14,r15,rbx,rbp; pop rbp,rbx,r15,r14,r13,r12,rbp,rbx; ret
  const EIGHT_CALLEE_PUSHES =
    "53 55 41 54 41 55 41 56 41 57 53 55 5d 5b 41 5f 41 5e 41 5d 41 5c 5d 5b c3";
  const leaf8 = assertShadowMatches("eight-pushes-leaf", EIGHT_CALLEE_PUSHES, LEAF_PROFILE);
  assert.equal(leaf8.ok, true, leaf8.message);
  assert.equal(leaf8.facts?.stackBytes, 64);

  // 9 callee-saved pushes (72 B > LEAF_PROFILE maxFrameBytes 64): refused on LEAF_PROFILE
  const NINE_CALLEE_PUSHES =
    "53 55 41 54 41 55 41 56 41 57 53 55 53 5b 5d 5b 41 5f 41 5e 41 5d 41 5c 5d 5b c3";
  const leaf9 = assertShadowMatches("nine-pushes-leaf-overflow", NINE_CALLEE_PUSHES, LEAF_PROFILE);
  assert.equal(leaf9.ok, false);
  assert.equal(leaf9.code, "stack-imbalance");
  assert.match(leaf9.message, /allows 64 bytes of frame/);

  // 9 general pushes (72 B <= SIMD_PROFILE maxFrameBytes 512): accepted on SIMD_PROFILE
  const NINE_GENERAL_PUSHES =
    "53 55 41 54 41 55 41 56 41 57 57 56 50 58 5e 5f 41 5f 41 5e 41 5d 41 5c 5d 5b c3";
  const simd9 = assertShadowMatches("nine-pushes-simd", NINE_GENERAL_PUSHES, SIMD_PROFILE);
  assert.equal(simd9.ok, true, simd9.message);
  assert.equal(simd9.facts?.stackBytes, 72);
});

test("cold-path frame allocations join high-water frameAlloc on x86-64 and ARM64 (including inside loops)", () => {
  // x86-64: test rsi,rsi; jz +12; sub rsp,64; mov [rsp],rdi; add rsp,64; xor eax,eax; ret
  const COLD_X64 = "48 85 f6 74 0c 48 83 ec 40 48 89 3c 24 48 83 c4 40 31 c0 c3";
  const x64 = assertShadowMatches("cold-frame-x64", COLD_X64, SIMD_PROFILE);
  assert.equal(x64.ok, true, x64.message);
  assert.equal(x64.facts?.stackBytes, 64);

  // x86-64 loop with cold sub rsp,32 / add rsp,32 inside loop body (exercises widenFrame Math.max)
  const COLD_LOOP_X64 =
    "31 d2 48 39 f2 73 12 48 85 d2 74 08 48 83 ec 20 48 83 c4 20 48 ff c2 eb e9 c3";
  const loopX64 = assertShadowMatches("cold-loop-x64", COLD_LOOP_X64, SIMD_PROFILE);
  assert.equal(loopX64.ok, true, loopX64.message);
  assert.equal(loopX64.facts?.stackBytes, 32);
  assert.equal(loopX64.facts?.loops, 1);

  // ARM64: cbz x1,+16; sub sp,sp,#64; str x0,[sp,#0]; add sp,sp,#64; movz x0,#0; ret
  const COLD_ARM64 = "81 00 00 b4 ff 03 01 d1 e0 03 00 f9 ff 03 01 91 00 00 80 d2 c0 03 5f d6";
  const arm64 = assertShadowMatches("cold-frame-arm64", COLD_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(arm64.ok, true, arm64.message);
  assert.equal(arm64.facts?.stackBytes, 64);
});

test("high-water frameAlloc join is strictly stack-budget only: never grants live frame access or stale spills", () => {
  // x86-64 negative: after cold sub rsp,64 / add rsp,64 merges with hot rspOffset=0, reading [rsp+0] is still return address!
  const READ_RET_AFTER_COLD_X64 = "48 85 f6 74 08 48 83 ec 40 48 83 c4 40 48 8b 04 24 c3";
  const retRead = assertShadowMatches("read-ret-after-cold-x64", READ_RET_AFTER_COLD_X64, SIMD_PROFILE);
  assert.equal(retRead.ok, false);
  assert.equal(retRead.code, "illegal-memory-access");
  assert.match(retRead.message, /return address/);

  // x86-64 negative: cold path spills rdi at [rsp] then releases frame; post-merge reload of [rsp-64] cannot dereference
  const STALE_COLD_SPILL_X64 =
    "48 85 f6 74 0c 48 83 ec 40 48 89 3c 24 48 83 c4 40 48 8b 44 24 c0 48 85 f6 74 02 8a 08 c3";
  const stale = assertShadowMatches("stale-cold-spill-x64", STALE_COLD_SPILL_X64, SIMD_PROFILE);
  assert.equal(stale.ok, false);
  assert.equal(stale.code, "illegal-memory-access");
  assert.match(stale.message, /not a proven pointer/);

  // ARM64 negative: after cold sub sp,sp,#64 / add sp,sp,#64 merges with hot sp=0, reading [sp,#0] is refused
  const READ_AFTER_COLD_ARM64 =
    "81 00 00 b4 ff 03 01 d1 e0 03 00 f9 ff 03 01 91 e2 03 40 f9 c0 03 5f d6";
  const arm64Bad = assertShadowMatches("read-after-cold-arm64", READ_AFTER_COLD_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(arm64Bad.ok, false);
  assert.equal(arm64Bad.code, "illegal-memory-access");

  // x86-64 negative: high-water frameAlloc (480 B) IS charged to call stack budget (480 + 8 + 64 = 552 > 512)
  const COLD_CALL_OVER_BUDGET =
    "48 85 f6 74 0e 48 81 ec e0 01 00 00 48 81 c4 e0 01 00 00 48 83 ec 08 ba 01 00 00 00 e8 df 00 00 00 48 83 c4 08 c3";
  const overBudget = assertShadowMatches("cold-call-over-budget", COLD_CALL_OVER_BUDGET, SIMD_PROFILE, callTable(64));
  assert.equal(overBudget.ok, false);
  assert.equal(overBudget.code, "stack-imbalance");
  assert.match(overBudget.message, /stack bytes/);
});

test("byte-interval 32-bit spills preserve bounds on x86-64 and ARM64 while partial overlap and width mismatch fail closed", () => {
  // x86-64 positive: two disjoint 4-byte spills [rsp+0] (0..0) and [rsp+4] (7..7); reload [rsp+0] and index [rdi+rax]
  const SPILL32_X64 =
    "48 83 ec 10 31 c0 89 04 24 ba 07 00 00 00 89 54 24 04 8b 04 24 48 85 f6 74 03 8a 0c 07 48 83 c4 10 c3";
  const okX64 = assertShadowMatches("spill32-disjoint-x64", SPILL32_X64, SIMD_PROFILE);
  assert.equal(okX64.ok, true, okX64.message);

  // ARM64 positive: sub sp,sp,#16; cbz x1,+24; mov w2,#0; str w2,[sp,#0]; mov w3,#7; str w3,[sp,#4]; ldr w4,[sp,#0]; ldrb w0,[x0,x4]; add sp,sp,#16; ret
  const SPILL32_ARM64 =
    "ff 43 00 d1 e1 00 00 b4 02 00 80 52 e2 03 00 b9 e3 00 80 52 e3 07 00 b9 e4 03 40 b9 00 68 64 38 ff 43 00 91 c0 03 5f d6";
  const okArm64 = assertShadowMatches("spill32-disjoint-arm64", SPILL32_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(okArm64.ok, true, okArm64.message);

  // x86-64 negative: 4-byte store to [rsp+4] partially overlaps 8-byte pointer spill at [rsp+0], invalidating it
  const PARTIAL_OVERLAP_X64 =
    "48 83 ec 10 48 89 3c 24 89 44 24 04 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 c3";
  const overlapX64 = assertShadowMatches("partial-overlap-x64", PARTIAL_OVERLAP_X64, SIMD_PROFILE);
  assert.equal(overlapX64.ok, false);
  assert.equal(overlapX64.code, "illegal-memory-access");
  assert.match(overlapX64.message, /not a proven pointer/);

  // x86-64 negative: 32-bit store of pointer truncates upper 32 bits, never preserves PtrVal
  const PTR_TRUNC32_X64 =
    "48 83 ec 10 89 3c 24 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 10 c3";
  const truncX64 = assertShadowMatches("ptr-trunc32-x64", PTR_TRUNC32_X64, SIMD_PROFILE);
  assert.equal(truncX64.ok, false);
  assert.equal(truncX64.code, "illegal-memory-access");
  assert.match(truncX64.message, /not a proven pointer/);

  // x86-64 negative: 64-bit reload of 4-byte spill at [rsp+0] fails exact-interval check
  const WIDE_RELOAD_OF_32_X64 =
    "48 83 ec 10 c7 04 24 00 00 00 00 48 8b 04 24 48 85 f6 74 03 8a 0c 07 48 83 c4 10 c3";
  const wideReload = assertShadowMatches("wide-reload-of-32-x64", WIDE_RELOAD_OF_32_X64, SIMD_PROFILE);
  assert.equal(wideReload.ok, false);
  assert.equal(wideReload.code, "illegal-memory-access");
  assert.match(wideReload.message, /no bounded value/);

  // ARM64 negative: 4-byte store to [sp,#4] partially overlaps 8-byte pointer spill at [sp,#0]
  const PARTIAL_OVERLAP_ARM64 =
    "ff 43 00 d1 e0 03 00 f9 e2 07 00 b9 e3 03 40 f9 41 00 00 b4 60 00 40 39 ff 43 00 91 c0 03 5f d6";
  const overlapArm64 = assertShadowMatches("partial-overlap-arm64", PARTIAL_OVERLAP_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(overlapArm64.ok, false);
  assert.equal(overlapArm64.code, "illegal-memory-access");
  assert.match(overlapArm64.message, /not a proven pointer/);
});

test("red-zone spills preserve bounds in x86-64 leaves and are cleared by calls and overlapping pushes", () => {
  // Positive: mov [rsp-8],rdi; mov rax,[rsp-8]; test rsi,rsi; jz +2; mov cl,[rax]; ret
  const RED_ZONE_PTR_SPILL = "48 89 7c 24 f8 48 8b 44 24 f8 48 85 f6 74 02 8a 08 c3";
  const okRz = assertShadowMatches("red-zone-ptr-spill", RED_ZONE_PTR_SPILL, LEAF_PROFILE);
  assert.equal(okRz.ok, true, okRz.message);
  assert.equal(okRz.facts?.stackBytes, 0);

  // Negative: red-zone spill cleared across direct call
  const RED_ZONE_CLEARED_BY_CALL =
    "48 83 ec 08 48 89 7c 24 f8 ba 01 00 00 00 e8 ed 00 00 00 48 8b 44 24 f8 48 85 f6 74 02 8a 08 48 83 c4 08 c3";
  const afterCall = assertShadowMatches("red-zone-call-clear", RED_ZONE_CLEARED_BY_CALL, SIMD_PROFILE, callTable(16));
  assert.equal(afterCall.ok, false);
  assert.equal(afterCall.code, "illegal-memory-access");
  assert.match(afterCall.message, /not a proven pointer/);

  // Negative: push rbx creates savedReg at [1, 8], invalidating red-zone spill at [rsp-8] ([1, 8])
  const RED_ZONE_CLEARED_BY_PUSH =
    "48 89 7c 24 f8 53 5b 48 8b 44 24 f8 48 85 f6 74 02 8a 08 c3";
  const afterPush = assertShadowMatches("red-zone-push-clear", RED_ZONE_CLEARED_BY_PUSH, LEAF_PROFILE);
  assert.equal(afterPush.ok, false);
  assert.equal(afterPush.code, "illegal-memory-access");
  assert.match(afterPush.message, /not a proven pointer/);
});

test("MAX_TRACKED_SPILL_SLOTS is 128 and shared byte-interval stack-slot helpers enforce disjointness and caps", () => {
  assert.equal(MAX_TRACKED_SPILL_SLOTS, 128);

  const frame = emptyFrame();
  frame.rspOffset = 1024;
  frame.frameAlloc = 1024;
  setFrameSavedRegSlot(frame, 8, regIndex("rbx"));

  // Track 128 distinct 4-byte spills (intervals [9..12] .. [517..520]): all 128 retained!
  for (let i = 0; i < 128; i++) {
    const lo = 9 + i * 4;
    const hi = lo + 3;
    setFrameSpillInterval(frame, lo, hi, intVal(i, i, null, null));
  }
  assert.deepEqual(readFrameSpillInterval(frame, 9, 12), intVal(0, 0, null, null));
  assert.deepEqual(readFrameSpillInterval(frame, 9 + 39 * 4, 12 + 39 * 4), intVal(39, 39, null, null));
  assert.deepEqual(readFrameSpillInterval(frame, 9 + 127 * 4, 12 + 127 * 4), intVal(127, 127, null, null));

  // 129th spill soundly drops to untracked local without evicting earlier spills or savedReg
  setFrameSpillInterval(frame, 601, 604, intVal(999, 999, null, null));
  assert.equal(readFrameSpillInterval(frame, 601, 604), null);
  assert.deepEqual(frame.slots.get(8), { kind: "savedReg", origReg: regIndex("rbx") });
  assert.deepEqual(readFrameSpillInterval(frame, 9, 12), intVal(0, 0, null, null));

  // savedReg creation invalidates any overlapping spill interval
  setFrameSavedRegSlot(frame, 16, regIndex("rbp"));
  assert.equal(readFrameSpillInterval(frame, 9, 12), null);
  assert.equal(readFrameSpillInterval(frame, 13, 16), null);
  assert.deepEqual(readFrameSpillInterval(frame, 17, 20), intVal(2, 2, null, null));

  // Generic ByteIntervalSpill helpers reusable by catalog/verify.ts
  const generic = new Map<number, ByteIntervalSpill<string>>();
  setGenericSpillInterval(generic, 1, 8, "wide");
  assert.equal(readGenericSpillInterval(generic, 1, 8), "wide");
  assert.equal(readGenericSpillInterval(generic, 5, 8), null);
  setGenericSpillInterval(generic, 5, 8, "narrow-hi");
  assert.equal(readGenericSpillInterval(generic, 1, 8), null);
  assert.equal(readGenericSpillInterval(generic, 5, 8), "narrow-hi");
  setGenericSpillInterval(generic, 1, 4, "narrow-lo");
  assert.equal(readGenericSpillInterval(generic, 1, 4), "narrow-lo");
  assert.equal(readGenericSpillInterval(generic, 5, 8), "narrow-hi");
  invalidateGenericSpillIntervals(generic, 4, 5);
  assert.equal(generic.size, 0);
  setGenericSpillInterval(generic, 9, 16, "red-zone");
  clobberGenericSpillsBelowRsp(generic, 8);
  assert.equal(generic.size, 0);
});
