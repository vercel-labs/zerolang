/**
 * Repro and regression tests for the relational facts the unrolled-loop verifier adds
 * (`lenModMasks`, `regLeq`, `regDiffs`, `regSumLen`, `negLenGap`, pointer walks) and the
 * patch-point rules around them. Each test below is a program or a state pair the verifier
 * must REFUSE; before the fix it was accepted, i.e. it proved a bound that does not hold.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { createHash } from "node:crypto";

import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { applyCallContract } from "../src/verify/calls.ts";
import { decodeOneX64 } from "../src/verify/decode-x64.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { refineOnBranch } from "../src/verify/transfer.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { verifyLeafWithStates } from "../src/verify/index.ts";
import {
  emptyFrame,
  intVal,
  joinState,
  copyState,
  equalState,
  noWritten,
  stateLeq,
  topVal,
  type FlowState,
} from "../src/verify/domain.ts";

/** A one-region state whose length pair is `[0, 4096)` over `buf`, as a leaf entry state. */
function entryLikeState(): FlowState {
  const count = DEFAULT_ARCH.gprCount;
  const regs = [];
  for (let i = 0; i < count; i++) regs.push(topVal());
  return {
    regs,
    lenLo: 0,
    lenHi: 4096,
    lengthRegion: "buf",
    regions: [
      { id: "buf", lenLo: 0, lenHi: 4096, writable: false, related: true, drivers: [], baseAlign: 1 } as FlowState["regions"][number],
    ],
    frame: emptyFrame(),
    flags: null,
    written: noWritten(count),
  };
}

test("a join that drops a length-modulus proof never compares equal to (or below) the state that still carries it", () => {
  const proof = entryLikeState();
  proof.lenModMasks = new Map<number, number>([[9, 3]]); // r9 holds `L & 3`, and L is a multiple of 4

  const weaker = entryLikeState(); // same state, no mask fact (the join of two predecessor states)

  const joined = joinState(proof, weaker);
  assert.ok(joined !== null, "the two states join");
  if (joined === null) return;

  // The joined state holds strictly less information than `proof`. If it compared equal to it,
  // the fixpoint would keep the narrower state and a later length guard would prove a bound that
  // only holds on one incoming path.
  assert.equal(equalState(joined, proof), false, "a join that dropped a modulus must not compare equal to its predecessor");
  assert.equal(stateLeq(joined, proof), false, "a join that dropped a modulus must not compare below its predecessor");
  assert.equal(stateLeq(proof, joined), true, "the stronger state must still compare below the weaker one");
  assert.equal(stateLeq(proof, proof) && equalState(proof, copyState(proof)), true, "a state still compares equal to itself");
});

/** Decoded bytes plus the per-instruction states the verifier reached, or the refusal. */
function statesOf(hex: string): { insns: { offset: number; opName: string }[]; states: FlowState[] } {
  const bytes = hex.trim().split(/\s+/).map((b) => Number.parseInt(b, 16));
  const res = verifyLeafWithStates(bytes, LEAF_PROFILE);
  assert.equal(res.ok, true, res.ok ? "" : `${res.result.code}: ${res.result.message}`);
  if (!res.ok) throw new Error("unreachable");
  return { insns: res.insns, states: res.states };
}

test("a counter below the length only proves a negative gap when the tracker has no slack", () => {
  // Shape a decremented loop leaves behind: the tracker's counter moved, so the saved gap gained a
  // one-step slack and `counter < L` no longer implies the gap is below zero.
  const build = (slack: number): FlowState => {
    const st = entryLikeState();
    st.regs[1] = intVal(0, 0, null, null); // rcx: the counter
    st.regs[6] = intVal(0, 4096, 0, 0); // rsi: the length variable
    st.regs[8] = intVal(0, 0, null, null); // r8: the saved negative gap
    st.negLenGap = { reg: 8, counter: 1, remReg: -1, maxRem: 0, slack, strictlyNeg: false };
    st.flags = {
      kind: "cmp",
      width: 64,
      lhs: { kind: "reg", reg: 1, sub: "full64" },
      rhs: { kind: "reg", reg: 6, sub: "full64" },
    };
    return st;
  };

  const slackOne = refineOnBranch(build(1), "b", false);
  assert.ok(slackOne !== null);
  assert.equal(
    slackOne.negLenGap?.strictlyNeg === true,
    false,
    "with a one-step slack the gap can be zero, so `counter < L` must not mark it strictly negative",
  );

  // Positive control: a tracker whose gap is exactly `counter - L` still learns the sign.
  const exact = refineOnBranch(build(0), "b", false);
  assert.ok(exact !== null);
  assert.equal(exact.negLenGap?.strictlyNeg, true, "an exact gap below the length is strictly negative");
});

function funcReturningInt(hex: string, id: string): RoutineContract {
  const allGpr = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
  const raw = {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(hexOf(hex))).digest("hex"),
    code_bytes: hexOf(hex).length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "rax", name: "val", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: ["rax", "flags"],
      preserves: allGpr.filter((r) => r !== "rax"),
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: { op: "const", value: 0 } },
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parseJson failed");
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true, validated.ok ? "" : JSON.stringify(validated.errors));
  if (!validated.ok) throw new Error("invalid contract");
  return validated.value;
}

function arm64StatesOf(hex: string): { insns: { offset: number; opName: string }[]; states: FlowState[] } {
  const bytes = hex.trim().split(/\s+/).map((b) => Number.parseInt(b, 16));
  const res = verifyLeafWithStates(bytes, LEAF_ARM64_PROFILE);
  assert.equal(res.ok, true, res.ok ? "" : `${res.result.code}: ${res.result.message}`);
  if (!res.ok) throw new Error("unreachable");
  return { insns: res.insns, states: res.states };
}

test("a gap with a bounded remainder is never marked strictly negative by `counter < L`", () => {
  const build = (maxRem: number): FlowState => {
    const st = entryLikeState();
    st.regs[1] = intVal(0, 0, null, null); // rcx: the counter
    st.regs[3] = intVal(0, maxRem, null, null); // rdx: the remainder, bounded by maxRem
    st.regs[6] = intVal(0, 4096, 0, 0); // rsi: the length variable
    st.regs[8] = intVal(0, 0, null, null); // r8: the saved gap
    st.negLenGap = { reg: 8, counter: 1, remReg: maxRem > 0 ? 3 : -1, maxRem, slack: 0, strictlyNeg: false };
    st.flags = {
      kind: "cmp",
      width: 64,
      lhs: { kind: "reg", reg: 1, sub: "full64" },
      rhs: { kind: "reg", reg: 6, sub: "full64" },
    };
    return st;
  };

  // `counter < L` bounds the gap by `maxRem - 1`, which is non-negative for a bounded remainder: a
  // later remainder-zero guard must not find a sign that was never proved.
  const withRemainder = refineOnBranch(build(3), "b", false);
  assert.ok(withRemainder !== null);
  assert.equal(
    withRemainder.negLenGap?.strictlyNeg === true,
    false,
    "a tracker with a bounded remainder can have a zero gap, so the sign is unproven",
  );

  const exact = refineOnBranch(build(0), "b", false);
  assert.ok(exact !== null);
  assert.equal(exact.negLenGap?.strictlyNeg, true, "a tracker with no remainder still learns the sign");
});

test("an AArch64 three-operand SUB that sets no flags does not synthesize a comparison", () => {
  // mov x3, #0; mov x5, x3; sub x5, x1, x3; ret
  // `sub` (no `s` suffix) leaves NZCV exactly as it was; only SUBS/CMP set them.
  const prog = "03 00 80 d2 e5 03 03 aa 25 00 03 cb c0 03 5f d6";
  const { insns, states } = arm64StatesOf(prog);

  const subIdx = insns.findIndex((i) => i.opName === "sub");
  assert.ok(subIdx >= 0, "the program holds the plain subtraction");
  const afterSub = states[subIdx + 1]!.flags;
  assert.equal(
    afterSub === null ? null : afterSub.kind,
    null,
    "a plain SUB sets no flags, so the state must not hold a comparison the hardware never made",
  );

  // Positive control: the flag-setting form is still understood.
  const subsProg = "03 00 80 d2 e5 03 03 aa 25 00 03 eb c0 03 5f d6"; // subs x5, x1, x3
  const subsStates = arm64StatesOf(subsProg);
  const subsIdx = subsStates.insns.findIndex((i) => i.opName === "subs");
  assert.ok(subsIdx >= 0);
  const afterSubs = subsStates.states[subsIdx + 1]!.flags;
  assert.notEqual(afterSubs === null ? null : afterSubs.kind, null, "SUBS does set the flags");
});

function hexOf(hex: string): number[] {
  return hex.trim().split(/\s+/).map((b) => Number.parseInt(b, 16));
}

function funcContract(
  hex: string,
  id: string,
  clobbers: readonly string[],
  params: readonly unknown[],
): RoutineContract {
  const allGpr = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
  const raw = {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(hexOf(hex))).digest("hex"),
    code_bytes: hexOf(hex).length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns: [],
      clobbers,
      preserves: [...allGpr.filter((r) => clobbers.indexOf(r) < 0), ...(clobbers.indexOf("flags") >= 0 ? [] : ["flags"])],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: { op: "const", value: 0 } },
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parseJson failed");
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true, validated.ok ? "" : JSON.stringify(validated.errors));
  if (!validated.ok) throw new Error("invalid contract");
  return validated.value;
}

test("a call drops every relation that names a register the callee may clobber", () => {
  const bufParam = {
    reg: "rdi",
    name: "buf",
    kind: "ptr",
    access: "read",
    regions: ["buf"],
    span_bytes: { op: "const", value: 4096 },
    align: 1,
    nullable: false,
  };
  const calleeHex = "31 c9 c3"; // xor ecx, ecx ; ret  -- clobbers rax and rcx
  const callee = funcContract(calleeHex, "test/clobber_helper", ["rax", "rcx", "flags"], []);
  // xor eax, eax; mov rcx, rax; call callee; ret
  const callerHex = "31 c0 48 89 c1 e8 f6 00 00 00 c3";
  const caller = funcContract(callerHex, "test/clobber_caller", ["rax", "rcx", "flags"], [bufParam]);
  const callCtx = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "callee", entryVa: 0x1100, allowedOffsets: [0], callees: [], contract: callee }],
  };
  const res = verifyLeafWithStates(hexOf(callerHex), FUNC_V2_PROFILE, callCtx as never, caller);
  assert.equal(res.ok, true, res.ok ? "" : `${res.result.code}: ${res.result.message}`);
  if (!res.ok) return;

  const callIdx = res.insns.findIndex((i) => i.opName === "call");
  assert.ok(callIdx >= 0, "the program holds the call");
  const before = res.states[callIdx]!;
  assert.ok((before.regDiffs ?? []).length > 0, "the mov establishes a relation before the call");

  const after = res.states[callIdx + 1]!;
  const mentions = (reg: number): boolean => {
    for (const e of after.regLeq ?? []) if (e.lo === reg || e.hi === reg) return true;
    for (const e of after.regDiffs ?? []) if (e.a === reg || e.b === reg) return true;
    for (const e of after.regSumLen ?? []) if (e.a === reg || e.b === reg) return true;
    if (after.lenModMasks !== undefined && after.lenModMasks.has(reg)) return true;
    const g = after.negLenGap;
    if (g !== undefined && (g.reg === reg || g.counter === reg || g.remReg === reg)) return true;
    return false;
  };
  assert.equal(mentions(0) || mentions(1), false, "no relation may name a clobbered register after the call");
});

test("applyCallContract drops the relations of every register it clobbers or answers in", () => {
  // The copy `applyCallContract` takes carries the caller's relational facts into the callee's
  // result, so the facts that name a register the callee rewrites have to go there — the plain call
  // path, the tail-call path, and the IR transfer all come through this function.
  const callee = funcContract("31 c9 c3", "test/apply_call_clobber", ["rax", "rcx", "flags"], []);
  const state = entryLikeState();
  state.regs[0] = intVal(0, 0, null, null); // rax
  state.regs[1] = intVal(0, 0, null, null); // rcx
  state.regs[6] = intVal(0, 4096, 0, 0); // rsi: the length variable
  state.regDiffs = [{ a: 0, b: 1, delta: 0 }];
  state.regLeq = [{ lo: 0, hi: 1, offset: 0 }];
  state.lenModMasks = new Map<number, number>([[1, 3]]);
  state.negLenGap = { reg: 8, counter: 1, remReg: -1, maxRem: 0, slack: 0, strictlyNeg: false };

  const decoded = decodeOneX64([0xe8, 0x00, 0x00, 0x00, 0x00], 0);
  assert.equal(decoded.ok, true);
  if (!decoded.ok) return;
  const target = {
    rangeId: "callee",
    entryVa: 0x1100,
    allowedOffsets: [0],
    contract: callee,
    callees: [],
  };
  const called = applyCallContract(state, decoded.insn, target as never, FUNC_V2_PROFILE, null);
  assert.equal(called.ok, true, called.ok ? "" : called.violation.message);
  if (!called.ok) return;

  const after = called.state;
  const names = (reg: number): boolean =>
    (after.regLeq ?? []).some((e) => e.lo === reg || e.hi === reg) ||
    (after.regDiffs ?? []).some((e) => e.a === reg || e.b === reg) ||
    (after.regSumLen ?? []).some((e) => e.a === reg || e.b === reg) ||
    (after.lenModMasks !== undefined && after.lenModMasks.has(reg)) ||
    (after.negLenGap !== undefined &&
      (after.negLenGap.reg === reg || after.negLenGap.counter === reg || after.negLenGap.remReg === reg));
  assert.equal(names(0), false, "the answer register rax keeps no caller relation");
  assert.equal(names(1), false, "the clobbered rcx keeps no caller relation");
});

test("a call that answers in rax leaves no pre-call relation to bound the answer", () => {
  // From the independent check of the pushed head: rbx names the input, r12 its length.
  //   xor eax, eax; cmp rax, r12; jae out
  //   call callee            (callee: mov eax, 2000; ret)
  //   movzx eax, byte [rbx + rax]
  //   ret / out: ret
  // With L = 1 the call answers 2000 and the load reads 1999 bytes past the input. The pre-call
  // `rax < L` relation must not survive to bound the answer.
  const calleeHex = "b8 d0 07 00 00 c3"; // mov eax, 2000 ; ret
  const callee = funcReturningInt(calleeHex, "test/returns_2000");
  const callerHex = "31 c0 4c 39 e0 73 0a e8 f4 00 00 00 0f b6 04 03 c3 c3";
  const params = [
    {
      reg: "rbx",
      name: "buf",
      kind: "ptr",
      access: "read",
      regions: ["buf"],
      span_bytes: { op: "param", reg: "r12" },
      align: 1,
      nullable: false,
    },
    { reg: "r12", name: "len", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ];
  const caller = funcContract(callerHex, "test/returns_caller", ["rax", "flags"], params);
  const callCtx = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "callee", entryVa: 0x1100, allowedOffsets: [0], callees: [], contract: callee }],
  };
  const res = verifyLeaf(hexOf(callerHex), FUNC_V2_PROFILE, callCtx as never, caller);
  assert.equal(res.ok, false, "the call's answer must not be bounded by a relation from before the call");
});

test("an AArch64 three-operand SUB never starts a negative-gap tracker", () => {
  // mov x2, #0; mov x4, x2; sub x4, x1, x2; ret  -- `x4 = x1 - x2`, not `L - x2`
  const prog = "02 00 80 d2 e4 03 02 aa 24 00 02 cb c0 03 5f d6";
  const { states } = arm64StatesOf(prog);
  for (let i = 0; i < states.length; i++) {
    assert.equal(states[i]!.negLenGap === undefined, true, "a three-operand SUB computes a different value");
  }
});

test("an AArch64 UXTW index is never swapped into the base-pointer position", () => {
  // cbz x1, +12; sub x2, x1, #1; ldrb w3, [x2, w0, uxtw]; ret
  //
  // `x2` is the length minus one (an integer) and `w0` is the low 32 bits of the input pointer.
  // The symmetric base/index swap used to see the pointer in the index register and treat the
  // access as `buf[x2]`, which is in bounds — but the hardware forms `x2 + zext(low32(x0))`, an
  // address the analysis never bounded. A W-register index names only its low half.
  const prog = "61 00 00 b4 22 04 00 d1 43 48 60 38 c0 03 5f d6";
  const res = verifyLeaf(hexOf(prog), LEAF_ARM64_PROFILE);
  assert.equal(res.ok, false, "a zero-extended 32-bit pointer index must not be read as a full X pointer");
  if (!res.ok) assert.equal(res.code, "illegal-memory-access");
});

test("signed bounds refinement honors (or drops) MOV flag-rewrite offsets", () => {
  // x86-64 LEAF_PROFILE: rdi = buf, rsi = L in [0, 4096].
  //   00: 48 83 fe 0b           cmp rsi, 11
  //   04: 72 24                 jb out                ; L >= 11
  //   06: 49 c7 c2 ff ff ff ff  mov r10, -1           ; SInt64[-1, -1]
  //   0d: 48 83 fe 14           cmp rsi, 20
  //   11: 74 04                 je joined
  //   13: 49 83 c2 0b           add r10, 11           ; Int[10, 10]
  //   joined (17):                                    ; r10 = SInt64[-1, 10]
  //   17: 0f b6 07              movzx eax, byte [rdi] ; Int[0, 255]
  //   1a: 4c 8d 48 0a           lea r9, [rax + 10]    ; Int[10, 265], regDiff(rax, r9) = -10
  //   1e: 4c 39 d0              cmp rax, r10          ; cmp64(rax, SInt64[-1, 10])
  //   21: 4c 89 c8              mov rax, r9           ; flags.lhs = { reg: rax, offset: -10 }
  //   24: 7f 04                 jg out                ; fallthrough jle: v_before(rax) <= 10 => rax <= 20
  //   26: 0f b6 04 07           movzx eax, byte [rdi + rax] ; for L=11, buf[0]=10: reads buf[20] (9 B OOB!)
  //   out (2a):
  //   2a: c3                    ret
  const prog = [
    "48 83 fe 0b",
    "72 24",
    "49 c7 c2 ff ff ff ff",
    "48 83 fe 14",
    "74 04",
    "49 83 c2 0b",
    "0f b6 07",
    "4c 8d 48 0a",
    "4c 39 d0",
    "4c 89 c8",
    "7f 04",
    "0f b6 04 07",
    "c3",
  ].join(" ");
  const res = verifyLeaf(hexOf(prog), LEAF_PROFILE);
  assert.equal(res.ok, false, "signed branch refinement must not ignore MOV flag-rewrite offset on rax");
  if (!res.ok) assert.equal(res.code, "illegal-memory-access");
});

test("sum-relation join drops modDiff when incoming paths have different slacks", () => {
  // x86-64 LEAF_PROFILE: rdi = buf, rsi = L in [0, 4096].
  //   00: 48 83 fe 04          cmp rsi, 4
  //   04: 72 25                jb out            ; L >= 4
  //   06: 48 89 f1             mov rcx, rsi
  //   09: 48 83 e1 fc          and rcx, -4       ; rcx = L & ~3 (align >= 4, <= L)
  //   0d: 48 89 f2             mov rdx, rsi
  //   10: 48 83 e2 03          and rdx, 3        ; adds regSumLen(rcx, rdx, slack=0, modDiff=4)
  //   14: 48 85 d2             test rdx, rdx
  //   17: 75 12                jnz out           ; rdx == 0, L % 4 == 0
  //   19: 48 83 fe 08          cmp rsi, 8
  //   1d: 74 04                je skip_dec       ; path A: slack = 0, modDiff = 4
  //   1f: 48 83 e9 01          sub rcx, 1        ; path B (e.g. L=4): rcx = 3 = L-1, slack = -1
  //   skip_dec (23):                             ; join: slacks differ (0 vs -1) -> MUST drop modDiff!
  //   23: 48 39 f1             cmp rcx, rsi
  //   26: 74 03                je out            ; for L=4: 3 != 4 falls through!
  //   28: 8b 04 0f             mov eax, [rdi + rcx] ; 4-byte read at buf[3..6] on 4-byte buf (3 B OOB!)
  //   out (2b):
  //   2b: c3                   ret
  const prog = [
    "48 83 fe 04",
    "72 25",
    "48 89 f1",
    "48 83 e1 fc",
    "48 89 f2",
    "48 83 e2 03",
    "48 85 d2",
    "75 12",
    "48 83 fe 08",
    "74 04",
    "48 83 e9 01",
    "48 39 f1",
    "74 03",
    "8b 04 0f",
    "c3",
  ].join(" ");
  const res = verifyLeaf(hexOf(prog), LEAF_PROFILE);
  assert.equal(res.ok, false, "sum-relation join across differing slacks must drop modDiff and refuse OOB 4-byte load");
  if (!res.ok) assert.equal(res.code, "illegal-memory-access");
});
