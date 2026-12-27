/**
 * Phase 3 whole-program write-safety verifier (`verifyWriteSafety`) for portable cores
 * (`arch-x86_64` and `arch-aarch64`).
 *
 * Implements the closed writable-region abstract interpreter specified in Plan v3 §3.1:
 * - Abstract values: `Const(c)`, `Interval(lo, hi)`, `Ptr(region, lo, hi, allocId)`,
 *   `AllocResult(allocId, minSize)`, `Undefined`, and `Top`.
 * - Writable regions:
 *   1. `stack`: strictly `[-curDepth, 0)` relative to function-entry SP, excluding the
 *      saved return-address slot `[0, 8)` and every saved callee-saved register slot.
 *   2. `scratch`: `[0, 65536)` (loaded from `HostContext.scratch_ptr` at offset +40).
 *   3. `alloc(id)`: `[0, minSize)` while `id` is live; `host_mem_free` immediately scrubs
 *      every reference to `id` across registers and tracked stack slots to `Undefined`.
 * - Strictly non-writable (refused fail-closed with `core-unproved-store`): `context`,
 *   `rodata`, `shim_state`, `imports`, `code`, `Undefined`, `AllocResult` (unchecked),
 *   and `Top`.
 * - Every host-call output buffer (`ptr_w`) is checked against the same writable bounds
 *   (`core-unproved-host-buffer`).
 * - Sound widening fixpoint supports non-terminating server loops (e.g. `pingpong`).
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";

import {
  HOST_CONTEXT_LAYOUT,
  XPLAT_112K_LAYOUT,
  resolveAllowedHostSlots,
  slotIndexFromOffset,
  type HostSlotSpec,
} from "./host-abi.ts";
import { XPLAT_GUI_V1_LAYOUT, hasAppV1Profile, resolveHostSlotsWithProfiles } from "./app-v1.ts";
import type { IsaId } from "./targets.ts";
import { verifyCore, type VerifyCoreOptions } from "./verify-core.ts";

export type MemoryRegion =
  | "stack"
  | "scratch"
  | "context"
  | "rodata"
  | "alloc"
  | "argv_table"
  | "argv_str";

export type AbsVal =
  | { readonly kind: "const"; readonly value: number }
  | { readonly kind: "interval"; readonly lo: number; readonly hi: number }
  | { readonly kind: "ptr"; readonly region: MemoryRegion; readonly lo: number; readonly hi: number; readonly allocId: number }
  | { readonly kind: "alloc_result"; readonly allocId: number; readonly minSize: number }
  | { readonly kind: "cstr_bound"; readonly strId: number }
  | { readonly kind: "cstr_lt"; readonly strId: number }
  | { readonly kind: "cstr_byte"; readonly strId: number; readonly idxReg: string }
  | { readonly kind: "undef" }
  | { readonly kind: "top" };

export type WriteSafetySuccess = {
  readonly ok: true;
  readonly isa: IsaId;
  readonly writeSafety: "proved-in-bounds";
  readonly storesChecked: number;
  readonly hostBuffersChecked: number;
};

export type WriteSafetyFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type WriteSafetyResult = WriteSafetySuccess | WriteSafetyFailure;

const INF = Number.POSITIVE_INFINITY;
const NEG_INF = Number.NEGATIVE_INFINITY;
const MAX_TRACKED_INT = 0x7fff_ffff_ffff;
const WIDEN_THRESHOLD = 4;
const MAX_ITERS_PER_FN = 64;

function clampLo(v: number): number {
  if (!Number.isFinite(v) || v < -MAX_TRACKED_INT) return NEG_INF;
  if (v > MAX_TRACKED_INT) return INF;
  return v;
}

function clampHi(v: number): number {
  if (!Number.isFinite(v) || v > MAX_TRACKED_INT) return INF;
  if (v < -MAX_TRACKED_INT) return NEG_INF;
  return v;
}

const X64_ARG_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const ARM64_ARG_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
const X64_CALLEE_SAVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
const ARM64_CALLEE_SAVED: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
];
const X64_CALLER_SAVED: readonly string[] = [
  "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
];
const ARM64_CALLER_SAVED: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30",
];

const VAL_TOP: AbsVal = { kind: "top" };
const VAL_UNDEF: AbsVal = { kind: "undef" };

const X64_FLAG_WRITING_OPS: ReadonlySet<string> = new Set([
  "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg",
  "cmp", "test", "mul", "imul", "div", "idiv",
  "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr",
  "bsf", "bsr", "popcnt", "tzcnt", "lzcnt",
  "bt", "bts", "btr", "btc", "xadd", "cmpxchg",
  "clc", "stc", "cmc", "popfq",
  "andn", "blsi", "blsmsk", "blsr", "bzhi", "bextr",
  "comiss", "comisd", "ucomiss", "ucomisd",
  "vptest", "kortestb", "kortestw", "kortestd", "kortestq",
  "scasb", "scasw", "scasd", "scasq", "cmpsb", "cmpsw", "cmpsq",
  "syscall", "call",
]);

const ARM64_FLAG_WRITING_OPS: ReadonlySet<string> = new Set([
  "adds", "subs", "adcs", "sbcs", "ands", "bics",
  "cmn", "cmp", "tst", "fcmp", "fcmpe", "ccmp", "ccmn", "negs", "ngcs",
]);

/** True whenever an instruction can modify condition flags and must kill any prior compare fact. */
function killsCmpFact(isa: IsaId, insn: DecodedInsn): boolean {
  if (insn.flagEffect !== "none") return true;
  if (isa === "x86_64") return X64_FLAG_WRITING_OPS.has(insn.opName);
  return ARM64_FLAG_WRITING_OPS.has(insn.opName);
}

function fail(code: string, offset: number, message: string): WriteSafetyFailure {
  return { ok: false, code, offset, message };
}

function isRetInsn(insn: DecodedInsn): boolean {
  return insn.opClass === "ret" || insn.branchKind === "ret";
}

function normalizeX64Reg(reg: string): string {
  if (reg === "al" || reg === "ah" || reg === "ax" || reg === "eax" || reg === "rax") return "rax";
  if (reg === "bl" || reg === "bh" || reg === "bx" || reg === "ebx" || reg === "rbx") return "rbx";
  if (reg === "cl" || reg === "ch" || reg === "cx" || reg === "ecx" || reg === "rcx") return "rcx";
  if (reg === "dl" || reg === "dh" || reg === "dx" || reg === "edx" || reg === "rdx") return "rdx";
  if (reg === "sil" || reg === "si" || reg === "esi" || reg === "rsi") return "rsi";
  if (reg === "dil" || reg === "di" || reg === "edi" || reg === "rdi") return "rdi";
  if (reg === "bpl" || reg === "bp" || reg === "ebp" || reg === "rbp") return "rbp";
  if (reg === "spl" || reg === "sp" || reg === "esp" || reg === "rsp") return "rsp";
  if (reg.startsWith("r") && reg.length >= 2) {
    const tail = reg.slice(1);
    const last = tail[tail.length - 1];
    if (last === "b" || last === "w" || last === "d") {
      const base = tail.slice(0, -1);
      if (base === "8" || base === "9" || base === "10" || base === "11" || base === "12" || base === "13" || base === "14" || base === "15") {
        return "r" + base;
      }
    }
  }
  return reg;
}

function normalizeArm64Reg(reg: string): string {
  if (reg === "wsp") return "sp";
  if (reg === "wzr") return "xzr";
  if (reg.startsWith("w") && reg.length >= 2) return "x" + reg.slice(1);
  return reg;
}

function normReg(isa: IsaId, reg: string): string {
  return isa === "x86_64" ? normalizeX64Reg(reg) : normalizeArm64Reg(reg);
}

function isVecOrFpReg(reg: string): boolean {
  const r = reg.toLowerCase();
  if (r.startsWith("xmm") || r.startsWith("ymm") || r.startsWith("zmm") || r.startsWith("mm")) return true;
  if (/^[vqdsbh](?:[0-9]|[12][0-9]|3[01])$/.test(r)) return true;
  return false;
}

function invalidateOverlappingSavedSlots(
  savedSlots: Map<number, string>,
  writeLo: number,
  writeHi: number,
): void {
  for (const slotOff of Array.from(savedSlots.keys())) {
    const slotLo = -slotOff;
    const slotHi = -slotOff + 8;
    if (writeLo < slotHi && slotLo < writeHi) {
      savedSlots.delete(slotOff);
    }
  }
}

function isCalleeSaved(isa: IsaId, reg: string): boolean {
  const list = isa === "x86_64" ? X64_CALLEE_SAVED : ARM64_CALLEE_SAVED;
  for (let i = 0; i < list.length; i++) {
    if (list[i] === reg) return true;
  }
  return false;
}

function computeStackDepthDelta(isa: IsaId, insn: DecodedInsn): number {
  if (insn.stackDelta !== 0) return -insn.stackDelta;
  if (isa === "x86_64" && insn.opClass === "alu" && insn.dstReg === "rsp" && insn.opWidth === 64 && insn.immediate !== null && insn.srcReg === null) {
    if (insn.opName === "sub") return insn.immediate;
    if (insn.opName === "add") return -insn.immediate;
  }
  return 0;
}

function valEquals(a: AbsVal, b: AbsVal): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "const" && b.kind === "const") return a.value === b.value;
  if (a.kind === "interval" && b.kind === "interval") return a.lo === b.lo && a.hi === b.hi;
  if (a.kind === "ptr" && b.kind === "ptr") {
    return a.region === b.region && a.lo === b.lo && a.hi === b.hi && a.allocId === b.allocId;
  }
  if (a.kind === "alloc_result" && b.kind === "alloc_result") {
    return a.allocId === b.allocId && a.minSize === b.minSize;
  }
  if ((a.kind === "cstr_bound" && b.kind === "cstr_bound") || (a.kind === "cstr_lt" && b.kind === "cstr_lt")) {
    return a.strId === b.strId;
  }
  if (a.kind === "cstr_byte" && b.kind === "cstr_byte") {
    return a.strId === b.strId && a.idxReg === b.idxReg;
  }
  return true;
}

function joinVal(a: AbsVal, b: AbsVal): AbsVal {
  if (valEquals(a, b)) return a;
  if (a.kind === "top" || b.kind === "top") return VAL_TOP;
  if (a.kind === "undef" || b.kind === "undef") return VAL_UNDEF;
  // Inductive C-string bound joins: 0 <= 0 <= strlen(id), and (< strlen(id)) => (<= strlen(id)).
  if (
    (a.kind === "cstr_bound" || a.kind === "cstr_lt") &&
    ((b.kind === "const" && b.value === 0) || ((b.kind === "cstr_bound" || b.kind === "cstr_lt") && b.strId === a.strId))
  ) {
    return { kind: "cstr_bound", strId: a.strId };
  }
  if (
    (b.kind === "cstr_bound" || b.kind === "cstr_lt") &&
    ((a.kind === "const" && a.value === 0) || ((a.kind === "cstr_bound" || a.kind === "cstr_lt") && a.strId === b.strId))
  ) {
    return { kind: "cstr_bound", strId: b.strId };
  }
  if (a.kind === "const" && b.kind === "const") {
    return { kind: "interval", lo: Math.min(a.value, b.value), hi: Math.max(a.value, b.value) };
  }
  if (a.kind === "const" && b.kind === "interval") {
    return { kind: "interval", lo: Math.min(a.value, b.lo), hi: Math.max(a.value, b.hi) };
  }
  if (a.kind === "interval" && b.kind === "const") {
    return { kind: "interval", lo: Math.min(a.lo, b.value), hi: Math.max(a.hi, b.value) };
  }
  if (a.kind === "interval" && b.kind === "interval") {
    return { kind: "interval", lo: Math.min(a.lo, b.lo), hi: Math.max(a.hi, b.hi) };
  }
  if (a.kind === "ptr" && b.kind === "ptr" && a.region === b.region && a.allocId === b.allocId) {
    return {
      kind: "ptr",
      region: a.region,
      lo: Math.min(a.lo, b.lo),
      hi: Math.max(a.hi, b.hi),
      allocId: a.allocId,
    };
  }
  if (a.kind === "alloc_result" && b.kind === "alloc_result" && a.allocId === b.allocId) {
    return { kind: "alloc_result", allocId: a.allocId, minSize: Math.min(a.minSize, b.minSize) };
  }
  return VAL_TOP;
}

function widenVal(prev: AbsVal, next: AbsVal): AbsVal {
  const joined = joinVal(prev, next);
  if (valEquals(prev, joined)) return prev;
  if (prev.kind === "const" && joined.kind === "interval") {
    const lo = joined.lo < prev.value ? (joined.lo >= 0 ? 0 : NEG_INF) : prev.value;
    const hi = joined.hi > prev.value ? INF : prev.value;
    return { kind: "interval", lo, hi };
  }
  if (prev.kind === "interval" && joined.kind === "interval") {
    const lo = joined.lo < prev.lo ? (joined.lo >= 0 && prev.lo >= 0 ? 0 : NEG_INF) : prev.lo;
    const hi = joined.hi > prev.hi ? INF : prev.hi;
    return { kind: "interval", lo, hi };
  }
  if (prev.kind === "ptr" && joined.kind === "ptr" && prev.region === joined.region && prev.allocId === joined.allocId) {
    const lo = joined.lo < prev.lo ? (joined.lo >= 0 && prev.lo >= 0 ? 0 : NEG_INF) : prev.lo;
    const hi = joined.hi > prev.hi ? INF : prev.hi;
    return { kind: "ptr", region: prev.region, lo, hi, allocId: prev.allocId };
  }
  return joined;
}

function addOffset(v: AbsVal, deltaLo: number, deltaHi: number): AbsVal {
  if (v.kind === "cstr_lt" && deltaLo === 1 && deltaHi === 1) {
    return { kind: "cstr_bound", strId: v.strId };
  }
  if (v.kind === "const") {
    const lo = clampLo(v.value + deltaLo);
    const hi = clampHi(v.value + deltaHi);
    if (lo === hi && Number.isFinite(lo)) return { kind: "const", value: lo };
    return { kind: "interval", lo, hi };
  }
  if (v.kind === "interval") {
    return { kind: "interval", lo: clampLo(v.lo + deltaLo), hi: clampHi(v.hi + deltaHi) };
  }
  if (v.kind === "ptr") {
    return { kind: "ptr", region: v.region, lo: clampLo(v.lo + deltaLo), hi: clampHi(v.hi + deltaHi), allocId: v.allocId };
  }
  return VAL_TOP;
}

function valBounds(v: AbsVal): { readonly lo: number; readonly hi: number } | null {
  if (v.kind === "const") return { lo: v.value, hi: v.value };
  if (v.kind === "interval") return { lo: v.lo, hi: v.hi };
  return null;
}

function addAbsVals(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "ptr") {
    const bb = valBounds(b);
    return bb !== null ? addOffset(a, bb.lo, bb.hi) : VAL_TOP;
  }
  if (b.kind === "ptr") {
    const ab = valBounds(a);
    return ab !== null ? addOffset(b, ab.lo, ab.hi) : VAL_TOP;
  }
  const ab = valBounds(a);
  const bb = valBounds(b);
  if (ab !== null && bb !== null) {
    if (ab.lo === ab.hi && bb.lo === bb.hi) return { kind: "const", value: ab.lo + bb.lo };
    return { kind: "interval", lo: ab.lo + bb.lo, hi: ab.hi + bb.hi };
  }
  return VAL_TOP;
}

function subAbsVals(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "ptr") {
    const bb = valBounds(b);
    return bb !== null ? addOffset(a, -bb.hi, -bb.lo) : VAL_TOP;
  }
  const ab = valBounds(a);
  const bb = valBounds(b);
  if (ab !== null && bb !== null) {
    if (ab.lo === ab.hi && bb.lo === bb.hi) return { kind: "const", value: ab.lo - bb.lo };
    return { kind: "interval", lo: ab.lo - bb.hi, hi: ab.hi - bb.lo };
  }
  return VAL_TOP;
}

function scaleInterval(v: AbsVal, scale: number): { readonly lo: number; readonly hi: number } | null {
  const b = valBounds(v);
  if (b === null) return null;
  if (scale >= 0) return { lo: b.lo * scale, hi: b.hi * scale };
  return { lo: b.hi * scale, hi: b.lo * scale };
}

type CmpFact = {
  readonly reg: string;
  readonly rhsConst: number | null;
  readonly isTestSelf: boolean;
  readonly cstrStrId: number;
};

const CORE_BASE_VA = 0x4000;
const RODATA_BASE_VA = XPLAT_112K_LAYOUT.rodataOffset;
const RODATA_END_VA = RODATA_BASE_VA + XPLAT_112K_LAYOUT.rodataBytes;

/** Slots whose non-negative `i64` return value is strictly bounded above by `args[lenArgIndex]`. */
const HOST_RET_BOUNDED_BY_ARG: ReadonlyMap<number, number> = new Map<number, number>([
  [1, 2],  // host_read(h, buf, len)
  [2, 2],  // host_write(h, buf, len)
  [9, 1],  // host_get_random(buf, len)
  [10, 1], // host_sys_info(out, len)
  [11, 1], // host_user_name(out, len)
  [16, 2], // host_dir_read(dh, out, len)
  [23, 1], // host_getcwd(out, len)
  [32, 2], // host_poll_wait(ph, out, max, timeout_ms)
]);

function makeCmpFact(reg: string, rhsConst: number | null, isTestSelf: boolean, cstrStrId: number = -1): CmpFact {
  return { reg, rhsConst, isTestSelf, cstrStrId };
}

function isValidCstrScanIdx(val: AbsVal, strId: number): boolean {
  return (val.kind === "cstr_bound" && val.strId === strId) || (val.kind === "const" && val.value === 0);
}

function degradeForStackSpill(val: AbsVal): AbsVal {
  return val.kind === "cstr_byte" ? { kind: "interval", lo: 0, hi: 255 } : val;
}

function invalidateCstrBytesForIdx(state: WsState, idxReg: string): void {
  for (const [rk, rv] of state.regs) {
    if (rv.kind === "cstr_byte" && rv.idxReg === idxReg) {
      state.regs.set(rk, VAL_TOP);
    }
  }
  for (const [sk, sv] of state.stackVals) {
    if (sv.kind === "cstr_byte" && sv.idxReg === idxReg) {
      state.stackVals.set(sk, VAL_TOP);
    }
  }
}

export type VerifyWriteSafetyOptions = VerifyCoreOptions & {
  /** Override distance from `core_base` to `rodata_base` (defaults to `0x14000` for `xplat-112k-v1`; `0x40000` for `xplat-gui-v1`). */
  readonly rodataOffsetFromCore?: number;
  /** Override maximum readable `.rodata` byte length (defaults to 16 KiB for `xplat-112k-v1`). */
  readonly rodataLimitBytes?: number;
};
function resolvePcRelRodata(
  targetVa: number,
  rodataBaseVa: number = RODATA_BASE_VA,
  rodataEndVa: number = RODATA_END_VA,
): AbsVal {
  if (targetVa >= rodataBaseVa && targetVa < rodataEndVa) {
    const off = targetVa - rodataBaseVa;
    return { kind: "ptr", region: "rodata", lo: off, hi: off, allocId: -1 };
  }
  return VAL_TOP;
}

type WsState = {
  readonly regs: Map<string, AbsVal>;
  readonly stackVals: Map<number, AbsVal>;
  readonly savedSlots: Map<number, string>;
  readonly liveAllocs: Map<number, number>;
  cmpFact: CmpFact | null;
};

function cloneState(s: WsState): WsState {
  return {
    regs: new Map<string, AbsVal>(s.regs),
    stackVals: new Map<number, AbsVal>(s.stackVals),
    savedSlots: new Map<number, string>(s.savedSlots),
    liveAllocs: new Map<number, number>(s.liveAllocs),
    cmpFact: s.cmpFact,
  };
}

function stateEquals(a: WsState, b: WsState): boolean {
  if (a.regs.size !== b.regs.size || a.stackVals.size !== b.stackVals.size || a.savedSlots.size !== b.savedSlots.size || a.liveAllocs.size !== b.liveAllocs.size) {
    return false;
  }
  for (const [k, v] of a.regs) {
    const bv = b.regs.get(k);
    if (bv === undefined || !valEquals(v, bv)) return false;
  }
  for (const [k, v] of a.stackVals) {
    const bv = b.stackVals.get(k);
    if (bv === undefined || !valEquals(v, bv)) return false;
  }
  for (const [k, v] of a.savedSlots) {
    if (b.savedSlots.get(k) !== v) return false;
  }
  for (const [k, v] of a.liveAllocs) {
    if (b.liveAllocs.get(k) !== v) return false;
  }
  const ac = a.cmpFact;
  const bc = b.cmpFact;
  if (ac === null && bc === null) return true;
  if (ac === null || bc === null) return false;
  return ac.reg === bc.reg && ac.rhsConst === bc.rhsConst && ac.isTestSelf === bc.isTestSelf && ac.cstrStrId === bc.cstrStrId;
}

function joinStates(prev: WsState, incoming: WsState, widen: boolean): WsState {
  const regs = new Map<string, AbsVal>();
  const regKeys = new Set<string>([...prev.regs.keys(), ...incoming.regs.keys()]);
  for (const k of regKeys) {
    const pv = prev.regs.get(k) ?? VAL_TOP;
    const iv = incoming.regs.get(k) ?? VAL_TOP;
    regs.set(k, widen ? widenVal(pv, iv) : joinVal(pv, iv));
  }

  const stackVals = new Map<number, AbsVal>();
  for (const [k, pv] of prev.stackVals) {
    const iv = incoming.stackVals.get(k);
    if (iv !== undefined) {
      stackVals.set(k, widen ? widenVal(pv, iv) : joinVal(pv, iv));
    }
  }

  // Protected saved callee-saved slots: union keeps any slot protected on EITHER incoming path
  // so no store after a join can overwrite a slot that may hold a saved callee-saved register!
  const savedSlots = new Map<number, string>(prev.savedSlots);
  for (const [k, v] of incoming.savedSlots) {
    savedSlots.set(k, v);
  }

  // Live allocations: intersection (an allocation is guaranteed live only if live on ALL paths!).
  const liveAllocs = new Map<number, number>();
  for (const [id, pSize] of prev.liveAllocs) {
    const iSize = incoming.liveAllocs.get(id);
    if (iSize !== undefined) {
      liveAllocs.set(id, Math.min(pSize, iSize));
    }
  }

  const cmpFact =
    prev.cmpFact !== null &&
    incoming.cmpFact !== null &&
    prev.cmpFact.reg === incoming.cmpFact.reg &&
    prev.cmpFact.rhsConst === incoming.cmpFact.rhsConst &&
    prev.cmpFact.isTestSelf === incoming.cmpFact.isTestSelf &&
    prev.cmpFact.cstrStrId === incoming.cmpFact.cstrStrId
      ? prev.cmpFact
      : null;

  return { regs, stackVals, savedSlots, liveAllocs, cmpFact };
}

function getReg(state: WsState, isa: IsaId, reg: string, curDepth: number): AbsVal {
  const n = normReg(isa, reg);
  if (n === "rsp" || n === "sp") {
    return { kind: "ptr", region: "stack", lo: -curDepth, hi: -curDepth, allocId: -1 };
  }
  if (n === "xzr") return { kind: "const", value: 0 };
  return state.regs.get(n) ?? VAL_TOP;
}

/** Evaluates a memory operand address in the abstract domain. */
function evalMemAddr(
  isa: IsaId,
  base: string | null,
  index: string | null,
  scale: number,
  disp: number,
  ripRelative: boolean,
  state: WsState,
  curDepth: number,
  insnOffset: number = 0,
  insnLength: number = 0,
  rodataBaseVa: number = RODATA_BASE_VA,
  rodataEndVa: number = RODATA_END_VA,
): AbsVal {
  if (ripRelative) {
    return resolvePcRelRodata(CORE_BASE_VA + insnOffset + insnLength + disp, rodataBaseVa, rodataEndVa);
  }
  let acc: AbsVal = { kind: "const", value: disp };
  if (base !== null) {
    acc = addAbsVals(getReg(state, isa, base, curDepth), acc);
  }
  if (index !== null) {
    const idxVal = getReg(state, isa, index, curDepth);
    const scaled = scaleInterval(idxVal, scale);
    if (scaled === null) return VAL_TOP;
    acc = addOffset(acc, scaled.lo, scaled.hi);
  }
  return acc;
}

/**
 * Checks whether `[addr, addr + byteWidth)` is provably inside a writable region
 * (`stack`, `scratch`, or live `alloc(id)`), disjoint from protected return/callee-saved slots.
 */
function checkWritableRange(
  addr: AbsVal,
  byteWidth: number,
  curDepth: number,
  savedSlots: Map<number, string>,
  liveAllocs: Map<number, number>,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (!Number.isFinite(byteWidth) || byteWidth < 0 || byteWidth > MAX_TRACKED_INT) {
    return { ok: false, reason: `unbounded or negative write width (${String(byteWidth)})` };
  }
  if (byteWidth === 0) {
    // Even zero-length output buffer must point to a valid writable region (not Top/freed/rodata).
    if (addr.kind !== "ptr") {
      return { ok: false, reason: `buffer address is not a proved writable pointer (${addr.kind})` };
    }
  }
  if (addr.kind !== "ptr") {
    return { ok: false, reason: `store target is '${addr.kind}', not a proved writable region pointer` };
  }
  if (!Number.isFinite(addr.lo) || !Number.isFinite(addr.hi) || addr.lo > addr.hi) {
    return { ok: false, reason: `store offset interval [${String(addr.lo)}, ${String(addr.hi)}] in '${addr.region}' is unbounded` };
  }

  if (addr.region === "stack") {
    // Stack offsets are negative relative to function-entry SP: active frame is [-curDepth, 0).
    if (addr.lo < -curDepth) {
      return { ok: false, reason: `stack write [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) reaches below current SP (-${String(curDepth)})` };
    }
    if (addr.hi + byteWidth > 0) {
      return { ok: false, reason: `stack write [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) overflows frame into saved return slot [0, 8)` };
    }
    // Check non-overlap with every protected saved callee-saved register slot at [-slotOff, -slotOff + 8).
    const writeLo = addr.lo;
    const writeHi = addr.hi + byteWidth;
    for (const [slotOff, regName] of savedSlots) {
      const slotLo = -slotOff;
      const slotHi = -slotOff + 8;
      if (writeLo < slotHi && slotLo < writeHi) {
        return {
          ok: false,
          reason: `stack write [${String(writeLo)}, ${String(writeHi)}) overlaps saved callee-saved '${regName}' slot [${String(slotLo)}, ${String(slotHi)})`,
        };
      }
    }
    return { ok: true };
  }

  if (addr.region === "scratch") {
    const limit = XPLAT_112K_LAYOUT.scratchBytes;
    if (addr.lo < 0 || addr.hi + byteWidth > limit) {
      return {
        ok: false,
        reason: `scratch write [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds 64 KiB scratch region [0, ${String(limit)})`,
      };
    }
    return { ok: true };
  }

  if (addr.region === "alloc") {
    const allocSize = liveAllocs.get(addr.allocId);
    if (allocSize === undefined) {
      return { ok: false, reason: `write through freed or non-live allocation id=${String(addr.allocId)}` };
    }
    if (addr.lo < 0 || addr.hi + byteWidth > allocSize) {
      return {
        ok: false,
        reason: `alloc(${String(addr.allocId)}) write [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds proved allocation size [0, ${String(allocSize)})`,
      };
    }
    return { ok: true };
  }

  return { ok: false, reason: `region '${addr.region}' is strictly read-only` };
}

/**
 * Checks whether `[addr, addr + byteWidth)` is provably inside a host-readable region
 * (`stack` excluding return/callee-saved slots, `scratch`, `rodata`, live `alloc(id)`,
 * or NUL-bounded `argv_str`). Refuses `context`, `argv_table`, freed/unchecked allocs,
 * raw integer constants, and `top`/`undef`.
 */
function checkReadableRange(
  addr: AbsVal,
  byteWidth: number,
  lenVal: AbsVal | null,
  curDepth: number,
  savedSlots: Map<number, string>,
  liveAllocs: Map<number, number>,
  rodataLimitBytes: number = XPLAT_112K_LAYOUT.rodataBytes,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (addr.kind !== "ptr") {
    return { ok: false, reason: `read buffer is '${addr.kind}', not a proved readable region pointer` };
  }
  if (addr.region === "argv_str") {
    if (addr.lo !== 0 || addr.hi !== 0) {
      return { ok: false, reason: `argv string read must start at base offset 0 (got [${String(addr.lo)}, ${String(addr.hi)}])` };
    }
    if (lenVal !== null) {
      if (lenVal.kind === "const" && lenVal.value === 0) return { ok: true };
      if ((lenVal.kind === "cstr_bound" || lenVal.kind === "cstr_lt") && lenVal.strId === addr.allocId) {
        return { ok: true };
      }
    }
    return { ok: false, reason: "argv string read requires a proved NUL-terminated scan length matching the same argv string" };
  }
  if (!Number.isFinite(byteWidth) || byteWidth < 0 || byteWidth > MAX_TRACKED_INT) {
    return { ok: false, reason: `unbounded or negative read width (${String(byteWidth)})` };
  }
  if (!Number.isFinite(addr.lo) || !Number.isFinite(addr.hi) || addr.lo > addr.hi) {
    return { ok: false, reason: `read offset interval [${String(addr.lo)}, ${String(addr.hi)}] in '${addr.region}' is unbounded` };
  }

  if (addr.region === "stack") {
    if (addr.lo < -curDepth) {
      return { ok: false, reason: `stack read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) reaches below current SP (-${String(curDepth)})` };
    }
    if (addr.hi + byteWidth > 0) {
      return { ok: false, reason: `stack read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) overflows frame into saved return slot [0, 8)` };
    }
    const readLo = addr.lo;
    const readHi = addr.hi + byteWidth;
    for (const [slotOff, regName] of savedSlots) {
      const slotLo = -slotOff;
      const slotHi = -slotOff + 8;
      if (readLo < slotHi && slotLo < readHi) {
        return {
          ok: false,
          reason: `stack read [${String(readLo)}, ${String(readHi)}) overlaps saved callee-saved '${regName}' slot [${String(slotLo)}, ${String(slotHi)})`,
        };
      }
    }
    return { ok: true };
  }

  if (addr.region === "scratch") {
    const limit = XPLAT_112K_LAYOUT.scratchBytes;
    if (addr.lo < 0 || addr.hi + byteWidth > limit) {
      return {
        ok: false,
        reason: `scratch read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds 64 KiB scratch region [0, ${String(limit)})`,
      };
    }
    return { ok: true };
  }

  if (addr.region === "rodata") {
    const limit = rodataLimitBytes;
    if (addr.lo < 0 || addr.hi + byteWidth > limit) {
      return {
        ok: false,
        reason: `rodata read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds rodata region [0, ${String(limit)})`,
      };
    }
    return { ok: true };
  }

  if (addr.region === "alloc") {
    const allocSize = liveAllocs.get(addr.allocId);
    if (allocSize === undefined) {
      return { ok: false, reason: `read through freed or non-live allocation id=${String(addr.allocId)}` };
    }
    if (addr.lo < 0 || addr.hi + byteWidth > allocSize) {
      return {
        ok: false,
        reason: `alloc(${String(addr.allocId)}) read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds proved allocation size [0, ${String(allocSize)})`,
      };
    }
    return { ok: true };
  }

  return { ok: false, reason: `region '${addr.region}' is not a host-readable buffer region` };
}

/** Narrows an abstract value on a branch edge given a comparison `reg <op> rhsConst`. */
function refineOnBranch(state: WsState, cond: string | null, taken: boolean): WsState {
  if (state.cmpFact === null || cond === null) return state;
  const fact = state.cmpFact;
  const cur = state.regs.get(fact.reg);
  if (cur === undefined) return state;

  const invertCond = (c: string): string => {
    if (c === "e" || c === "eq" || c === "z") return "ne";
    if (c === "ne" || c === "nz") return "e";
    if (c === "b" || c === "lo" || c === "c" || c === "nae") return "ae";
    if (c === "ae" || c === "hs" || c === "nc" || c === "nb") return "b";
    if (c === "be" || c === "ls" || c === "na") return "a";
    if (c === "a" || c === "hi" || c === "nbe") return "be";
    if (c === "l" || c === "lt" || c === "nge") return "ge";
    if (c === "ge" || c === "nl") return "l";
    if (c === "le" || c === "ng") return "g";
    if (c === "g" || c === "gt" || c === "nle") return "le";
    if (c === "s" || c === "mi") return "ns";
    if (c === "ns" || c === "pl") return "s";
    return "";
  };

  const eff = taken ? cond : invertCond(cond);

  // Refine NUL-terminated C-string index on `cmp byte [argv_str + idx], 0` branches.
  if (fact.cstrStrId >= 0) {
    if (isValidCstrScanIdx(cur, fact.cstrStrId)) {
      if (eff === "e" || eff === "eq" || eff === "z") {
        const next = cloneState(state);
        next.regs.set(fact.reg, { kind: "cstr_bound", strId: fact.cstrStrId });
        return next;
      }
      if (eff === "ne" || eff === "nz") {
        const next = cloneState(state);
        next.regs.set(fact.reg, { kind: "cstr_lt", strId: fact.cstrStrId });
        return next;
      }
    }
    return state;
  }

  // Refine unchecked `alloc_result` into a live `Ptr("alloc", 0, 0, id)` on non-negative (`>= 0`) branches.
  if (cur.kind === "alloc_result") {
    if (
      (fact.isTestSelf && (eff === "ns" || eff === "pl" || eff === "ge" || eff === "g" || eff === "gt")) ||
      (fact.rhsConst === 0 && (eff === "ge" || eff === "g" || eff === "gt" || eff === "ns" || eff === "pl"))
    ) {
      const next = cloneState(state);
      next.regs.set(fact.reg, { kind: "ptr", region: "alloc", lo: 0, hi: 0, allocId: cur.allocId });
      return next;
    }
    return state;
  }

  if (fact.rhsConst === null) return state;
  const k = fact.rhsConst;
  if (!Number.isFinite(k) || k < -MAX_TRACKED_INT || k > MAX_TRACKED_INT) return state;
  const b = cur.kind === "top" ? { lo: NEG_INF, hi: INF } : valBounds(cur);
  if (b === null) return state;

  let lo = b.lo;
  let hi = b.hi;
  if (eff === "b" || eff === "lo" || eff === "c" || eff === "nae") {
    // Unsigned < k is sound ONLY after `cmp`/`subs` (not `test`/`tst`) with 0 <= k <= MAX_TRACKED_INT < 2^63.
    if (fact.isTestSelf || k < 0) return state;
    lo = Math.max(lo, 0);
    hi = Math.min(hi, k - 1);
  } else if (eff === "be" || eff === "ls" || eff === "na") {
    if (fact.isTestSelf || k < 0) return state;
    lo = Math.max(lo, 0);
    hi = Math.min(hi, k);
  } else if (eff === "l" || eff === "lt" || eff === "nge") {
    hi = Math.min(hi, k - 1);
  } else if (eff === "le" || eff === "ng") {
    hi = Math.min(hi, k);
  } else if (eff === "ge" || eff === "nl") {
    lo = Math.max(lo, k);
  } else if (eff === "g" || eff === "gt" || eff === "nle") {
    lo = Math.max(lo, k + 1);
  } else if (eff === "e" || eff === "eq" || eff === "z") {
    lo = Math.max(lo, k);
    hi = Math.min(hi, k);
  } else if (eff === "ns" || eff === "pl") {
    // Sign flag (`SF`/`N`) reflects `reg`'s own sign ONLY after `test reg, reg` or `cmp reg, 0`;
    // after `cmp reg, K` with K != 0, `SF` is the sign of `(reg - K) mod 2^64` and proves NO bound on `reg`.
    if (!fact.isTestSelf && k !== 0) return state;
    lo = Math.max(lo, 0);
  } else if (eff === "s" || eff === "mi") {
    if (!fact.isTestSelf && k !== 0) return state;
    hi = Math.min(hi, -1);
  } else {
    return state;
  }

  if (lo > hi || (lo === NEG_INF && hi === INF)) return state;
  const next = cloneState(state);
  next.regs.set(fact.reg, lo === hi ? { kind: "const", value: lo } : { kind: "interval", lo, hi });
  return next;
}

/** Refines AArch64 `cbz`/`cbnz` on a `cstr_byte` loaded from `[argv_str + idxReg]`. */
function refineOnCbz(state: WsState, isa: IsaId, insn: DecodedInsn, taken: boolean): WsState {
  if (isa !== "aarch64" || (insn.opName !== "cbz" && insn.opName !== "cbnz")) return state;
  if (insn.srcReg === null) return state;
  const regVal = state.regs.get(normalizeArm64Reg(insn.srcReg));
  if (regVal === undefined || regVal.kind !== "cstr_byte") return state;
  const idxVal = state.regs.get(regVal.idxReg);
  if (idxVal === undefined) return state;
  if (!isValidCstrScanIdx(idxVal, regVal.strId)) return state;
  const isZero = insn.opName === "cbz" ? taken : !taken;
  const next = cloneState(state);
  next.regs.set(
    regVal.idxReg,
    isZero ? { kind: "cstr_bound", strId: regVal.strId } : { kind: "cstr_lt", strId: regVal.strId },
  );
  return next;
}

/** Invalidates every tracked 8-byte stack slot overlapping `[wLo, wHi)` (relative to entry SP). */
function invalidateOverlappingStackVals(stackVals: Map<number, AbsVal>, wLo: number, wHi: number): void {
  if (!Number.isFinite(wLo) || !Number.isFinite(wHi)) {
    stackVals.clear();
    return;
  }
  for (const sOff of Array.from(stackVals.keys())) {
    const sLo = -sOff;
    const sHi = -sOff + 8;
    if (wLo < sHi && sLo < wHi) {
      stackVals.delete(sOff);
    }
  }
}

/**
 * Applies a decoded AArch64 `src2Modifier` (shift or extend) to the second operand's
 * abstract value. Fails closed to `VAL_TOP` on unbounded, negative, or complex modifiers.
 */
function applyArm64Src2Modifier(val: AbsVal, insn: DecodedInsn): AbsVal {
  if (!insn.operandModifier && (insn.src2Modifier === undefined || insn.src2Modifier === null)) {
    return val;
  }
  const mod = insn.src2Modifier;
  if (mod === undefined || mod === null) {
    return VAL_TOP;
  }
  if (mod.kind === "shift" && mod.shift === "lsl" && mod.amount >= 0 && mod.amount <= 20) {
    const scaled = scaleInterval(val, 1 << mod.amount);
    if (scaled === null) return VAL_TOP;
    const lo = clampLo(scaled.lo);
    const hi = clampHi(scaled.hi);
    if (!Number.isFinite(lo) || !Number.isFinite(hi)) return VAL_TOP;
    return lo === hi ? { kind: "const", value: lo } : { kind: "interval", lo, hi };
  }
  return VAL_TOP;
}

/** Scrubs every reference to a freed `allocId` from registers and tracked stack slots. */
function scrubFreedAlloc(state: WsState, allocId: number): void {
  state.liveAllocs.delete(allocId);
  for (const [k, v] of state.regs) {
    if ((v.kind === "ptr" && v.region === "alloc" && v.allocId === allocId) || (v.kind === "alloc_result" && v.allocId === allocId)) {
      state.regs.set(k, VAL_UNDEF);
    }
  }
  for (const [k, v] of state.stackVals) {
    if ((v.kind === "ptr" && v.region === "alloc" && v.allocId === allocId) || (v.kind === "alloc_result" && v.allocId === allocId)) {
      state.stackVals.set(k, VAL_UNDEF);
    }
  }
}

/**
 * Runs Phase 2 `verifyCore` followed by Phase 3 whole-program write-safety verification.
 * Every store and every host-call output buffer (`ptr_w`) must be statically proved in
 * bounds inside `stack` (excluding return/callee-saved slots), `scratch`, or live `alloc(id)`.
 */
export function verifyWriteSafety(opts: VerifyWriteSafetyOptions): WriteSafetyResult {
  // Always run Phase 2 core CFG, ABI, clobber, host-slot, and stack-ceiling verification first.
  const coreRes = verifyCore(opts);
  if (!coreRes.ok) {
    return fail(coreRes.code, coreRes.offset, coreRes.message);
  }

  const isa = opts.isa;
  const isAppV1 = hasAppV1Profile(opts.activeProfiles);
  const rodataBaseVa =
    opts.rodataOffsetFromCore !== undefined
      ? CORE_BASE_VA + opts.rodataOffsetFromCore
      : isAppV1
        ? CORE_BASE_VA + XPLAT_GUI_V1_LAYOUT.rodataOffsetFromCore
        : RODATA_BASE_VA;
  const rodataLimitBytes =
    opts.rodataLimitBytes !== undefined
      ? opts.rodataLimitBytes
      : isAppV1
        ? XPLAT_GUI_V1_LAYOUT.rodataMaxBytes
        : XPLAT_112K_LAYOUT.rodataBytes;
  const rodataEndVa = rodataBaseVa + rodataLimitBytes;
  const slotRes =
    opts.activeProfiles !== undefined && opts.activeProfiles.length > 0
      ? resolveHostSlotsWithProfiles(opts.allowedHostSlots, opts.activeProfiles)
      : resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotRes.ok) return fail(slotRes.code, 0, slotRes.message);
  const allowedSlotByIndex = new Map<number, HostSlotSpec>();
  for (let i = 0; i < slotRes.slots.length; i++) {
    const s = slotRes.slots[i]!;
    allowedSlotByIndex.set(s.index, s);
  }

  const decoded = isa === "x86_64" ? decodeLeaf(opts.bytes) : decodeArm64Leaf(opts.bytes);
  if (!decoded.ok) return fail(decoded.code, decoded.offset, decoded.message);
  const insns = decoded.insns;
  const indexByOffset = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    if (insns[i]!.segPrefix !== undefined) {
      return fail(
        "write-safety-segment-prefix",
        insns[i]!.offset,
        `segment-prefixed instruction (${insns[i]!.segPrefix}:) is forbidden in portable core write-safety`,
      );
    }
    indexByOffset.set(insns[i]!.offset, i);
  }

  let totalStoresChecked = 0;
  let totalHostBuffersChecked = 0;
  let nextAllocId = 1;
  let nextStrId = 1;

  for (let fi = 0; fi < coreRes.functionEntries.length; fi++) {
    const entryOff = coreRes.functionEntries[fi]!;
    const entryIdx = indexByOffset.get(entryOff)!;
    const isMain = entryOff === 0;

    // Recompute exact stack depth and successors for this function (already verified constant by Phase 2).
    const depthAtEntry = new Map<number, number>();
    const succMap = new Map<number, number[]>();
    const dfsQueue: Array<{ idx: number; depth: number }> = [{ idx: entryIdx, depth: 0 }];
    while (dfsQueue.length > 0) {
      const cur = dfsQueue.pop()!;
      if (depthAtEntry.has(cur.idx)) continue;
      depthAtEntry.set(cur.idx, cur.depth);
      const insn = insns[cur.idx]!;
      const nextDepth = cur.depth + computeStackDepthDelta(isa, insn);
      const succs: number[] = [];
      if (isRetInsn(insn)) {
        // terminal
      } else if (insn.branchKind === "call") {
        const target = insn.branchTarget as number;
        const spec = target < 0 ? allowedSlotByIndex.get(slotIndexFromOffset(target)) : undefined;
        if (spec === undefined || !spec.noreturn) {
          succs.push(cur.idx + 1);
        }
      } else if (insn.branchKind === "jmp") {
        succs.push(indexByOffset.get(insn.branchTarget as number)!);
      } else if (insn.branchKind === "jcc") {
        const tIdx = indexByOffset.get(insn.branchTarget as number)!;
        succs.push(cur.idx + 1);
        if (tIdx !== cur.idx + 1) succs.push(tIdx);
      } else {
        succs.push(cur.idx + 1);
      }
      succMap.set(cur.idx, succs);
      for (let si = 0; si < succs.length; si++) {
        if (!depthAtEntry.has(succs[si]!)) {
          dfsQueue.push({ idx: succs[si]!, depth: nextDepth });
        }
      }
    }

    // Initial abstract state at function entry.
    const initRegs = new Map<string, AbsVal>();
    if (isMain) {
      initRegs.set(isa === "x86_64" ? "rdi" : "x0", {
        kind: "ptr",
        region: "context",
        lo: 0,
        hi: 0,
        allocId: -1,
      });
    }
    const initState: WsState = {
      regs: initRegs,
      stackVals: new Map<number, AbsVal>(),
      savedSlots: new Map<number, string>(),
      liveAllocs: new Map<number, number>(),
      cmpFact: null,
    };

    const inStates = new Map<number, WsState>();
    const visitCounts = new Map<number, number>();
    const predCount = new Map<number, number>();
    for (const [, succs] of succMap) {
      for (let si = 0; si < succs.length; si++) {
        const sIdx = succs[si]!;
        predCount.set(sIdx, (predCount.get(sIdx) ?? 0) + 1);
      }
    }
    inStates.set(entryIdx, initState);
    const worklist: number[] = [entryIdx];
    const inQueue = new Set<number>([entryIdx]);
    let wlHead = 0;

    const allocIdByCallOffset = new Map<number, number>();
    const strIdByLoadOffset = new Map<number, number>();

    const stepInsn = (
      idx: number,
      state: WsState,
      enforceChecks: boolean,
    ): { readonly next: WsState } | WriteSafetyFailure => {
      const insn = insns[idx]!;
      const curDepth = depthAtEntry.get(idx)!;
      const nextDepth = curDepth + computeStackDepthDelta(isa, insn);
      const next = cloneState(state);

      // Single post-step exit point: ANY SP increase (pop, post-index, pre-index, add sp/rsp)
      // drops every tracked stack/callee-saved slot below the new SP before returning.
      const finalizeStep = (out: WsState): { readonly next: WsState } => {
        if (nextDepth < curDepth) {
          for (const sOff of Array.from(out.savedSlots.keys())) {
            if (sOff > nextDepth) out.savedSlots.delete(sOff);
          }
          for (const sOff of Array.from(out.stackVals.keys())) {
            if (sOff > nextDepth) out.stackVals.delete(sOff);
          }
        }
        return { next: out };
      };

      // Host call handling: check output buffers (`ptr_w`), track `host_mem_alloc` / `host_mem_free`, clobber caller-saved regs.
      if (insn.branchKind === "call") {
        const target = insn.branchTarget as number;
        const callerSaved = isa === "x86_64" ? X64_CALLER_SAVED : ARM64_CALLER_SAVED;
        const argRegs = isa === "x86_64" ? X64_ARG_REGS : ARM64_ARG_REGS;
        const retReg = isa === "x86_64" ? "rax" : "x0";

        if (target < 0) {
          const spec = allowedSlotByIndex.get(slotIndexFromOffset(target))!;
          // Check EVERY host `ptr_w` output buffer and `ptr_r` input buffer against closed region bounds.
          for (let ai = 0; ai < spec.args.length; ai++) {
            const argSpec = spec.args[ai]!;
            if (argSpec.kind !== "ptr_w" && argSpec.kind !== "ptr_r") continue;
            const ptrVal = getReg(state, isa, argRegs[ai]!, curDepth);
            const lenVal = argSpec.lenArgIndex >= 0 ? getReg(state, isa, argRegs[argSpec.lenArgIndex]!, curDepth) : null;
            let maxAccessBytes = argSpec.fixedBytes;
            let lenProved = true;
            if (lenVal !== null) {
              const lb = valBounds(lenVal);
              if (lb === null || lb.lo < 0 || !Number.isFinite(lb.hi)) {
                lenProved = false;
                maxAccessBytes = INF;
              } else {
                maxAccessBytes = argSpec.fixedBytes > 0 ? lb.hi * argSpec.fixedBytes : lb.hi;
              }
            }

            if (argSpec.kind === "ptr_r") {
              if (enforceChecks) {
                totalHostBuffersChecked += 1;
                const isCstrArgv = ptrVal.kind === "ptr" && ptrVal.region === "argv_str";
                if (!lenProved && !isCstrArgv) {
                  return fail(
                    "core-unproved-host-buffer",
                    insn.offset,
                    `host call '${spec.name}' at 0x${insn.offset.toString(16)} has unproved input length '${spec.args[argSpec.lenArgIndex]!.name}'`,
                  );
                }
                const chk = checkReadableRange(
                  ptrVal,
                  maxAccessBytes,
                  lenVal,
                  curDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  rodataLimitBytes,
                );
                if (!chk.ok) {
                  return fail(
                    "core-unproved-host-buffer",
                    insn.offset,
                    `host call '${spec.name}' input buffer '${argSpec.name}' at 0x${insn.offset.toString(16)} failed read safety: ${chk.reason}`,
                  );
                }
              }
              continue;
            }

            if (enforceChecks) {
              totalHostBuffersChecked += 1;
              if (!lenProved) {
                return fail(
                  "core-unproved-host-buffer",
                  insn.offset,
                  `host call '${spec.name}' at 0x${insn.offset.toString(16)} has unproved output length '${spec.args[argSpec.lenArgIndex]!.name}'`,
                );
              }
              const chk = checkWritableRange(ptrVal, maxAccessBytes, curDepth, state.savedSlots, state.liveAllocs);
              if (!chk.ok) {
                return fail(
                  "core-unproved-host-buffer",
                  insn.offset,
                  `host call '${spec.name}' output buffer '${argSpec.name}' at 0x${insn.offset.toString(16)} failed write safety: ${chk.reason}`,
                );
              }
            }

            // Every tracked stack slot AND saved return/callee-saved slot overlapping this host output buffer becomes untrusted.
            if (ptrVal.kind === "ptr" && ptrVal.region === "stack") {
              invalidateOverlappingStackVals(next.stackVals, ptrVal.lo, ptrVal.hi + maxAccessBytes);
              invalidateOverlappingSavedSlots(next.savedSlots, ptrVal.lo, ptrVal.hi + maxAccessBytes);
            } else if (ptrVal.kind !== "ptr") {
              next.stackVals.clear();
              next.savedSlots.clear();
            }
          }

          // Handle `host_mem_alloc` (slot 4), `host_mem_free` (slot 5), and bounded byte-count returns.
          let hostRetVal: AbsVal = VAL_TOP;
          if (spec.allocEffect === "alloc") {
            const lenVal = getReg(state, isa, argRegs[0]!, curDepth);
            const lb = valBounds(lenVal);
            if (lb !== null && lb.lo > 0 && Number.isFinite(lb.lo)) {
              let id = allocIdByCallOffset.get(insn.offset);
              if (id === undefined) {
                id = nextAllocId;
                nextAllocId += 1;
                allocIdByCallOffset.set(insn.offset, id);
              }
              next.liveAllocs.set(id, lb.lo);
              hostRetVal = { kind: "alloc_result", allocId: id, minSize: lb.lo };
            }
          } else if (spec.allocEffect === "free") {
            const ptrVal = getReg(state, isa, argRegs[0]!, curDepth);
            const freeLenVal = getReg(state, isa, argRegs[1]!, curDepth);
            const freeLenBounds = valBounds(freeLenVal);
            const allocSize =
              ptrVal.kind === "ptr" && ptrVal.region === "alloc" && ptrVal.lo === 0 && ptrVal.hi === 0
                ? state.liveAllocs.get(ptrVal.allocId)
                : undefined;
            const lenSafe =
              allocSize !== undefined &&
              freeLenBounds !== null &&
              freeLenBounds.lo > 0 &&
              Number.isFinite(freeLenBounds.hi) &&
              freeLenBounds.hi <= allocSize;
            if (allocSize !== undefined && lenSafe) {
              scrubFreedAlloc(next, ptrVal.kind === "ptr" ? ptrVal.allocId : -1);
            } else if (enforceChecks) {
              return fail(
                "core-unproved-host-buffer",
                insn.offset,
                allocSize === undefined
                  ? `host_mem_free at 0x${insn.offset.toString(16)} requires a live base alloc pointer`
                  : `host_mem_free at 0x${insn.offset.toString(16)} length is unproved or exceeds allocation size (${String(allocSize)} B)`,
              );
            }
          } else {
            const boundedLenIdx = HOST_RET_BOUNDED_BY_ARG.get(spec.index);
            if (boundedLenIdx !== undefined) {
              const lenArgVal = getReg(state, isa, argRegs[boundedLenIdx]!, curDepth);
              const lb = valBounds(lenArgVal);
              if (lb !== null && lb.hi >= 0 && Number.isFinite(lb.hi)) {
                hostRetVal = { kind: "interval", lo: -4095, hi: lb.hi };
              }
            }
          }

          for (let ci = 0; ci < callerSaved.length; ci++) {
            const cReg = callerSaved[ci]!;
            next.regs.set(cReg, VAL_UNDEF);
            invalidateCstrBytesForIdx(next, cReg);
          }
          if (!spec.noreturn) {
            next.regs.set(retReg, hostRetVal);
          }
          next.cmpFact = null;
          return finalizeStep(next);
        }

        // Internal call: clobber caller-saved regs, return value is Top.
        for (let ci = 0; ci < callerSaved.length; ci++) {
          const cReg = callerSaved[ci]!;
          next.regs.set(cReg, VAL_UNDEF);
          invalidateCstrBytesForIdx(next, cReg);
        }
        next.regs.set(retReg, VAL_TOP);
        next.cmpFact = null;
        return finalizeStep(next);
      }

      // Refuse string / implicit-memory-write instructions (e.g., MOVS/STOS with or without REP) fail-closed.
      if (insn.opClass === "string") {
        if (enforceChecks) {
          totalStoresChecked += 1;
          return fail(
            "core-unproved-store",
            insn.offset,
            `string instruction '${insn.opName}' at 0x${insn.offset.toString(16)} has an implicit memory access not proved in bounds`,
          );
        }
        next.stackVals.clear();
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          const w = normReg(isa, insn.writesRegs[wi]!);
          if (w !== "rsp" && w !== "sp" && w !== "xzr") next.regs.set(w, VAL_TOP);
        }
        next.cmpFact = null;
        return finalizeStep(next);
      }

      // Track saved callee-saved stack slots (matching Phase 2 exact prologue/epilogue tracking).
      const isX64Push = isa === "x86_64" && insn.opClass === "push";
      const isX64Pop = isa === "x86_64" && insn.opClass === "pop";
      const isRegPush =
        isX64Push &&
        insn.readsRegs.length === 1 &&
        insn.immediate === null &&
        !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
      const isRegPop =
        isX64Pop &&
        insn.writesRegs.length === 1 &&
        !insn.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite");
      const isArm64SpStpStr =
        isa === "aarch64" &&
        (insn.opName === "stp" || insn.opName === "str") &&
        insn.memAccess.length >= 1 &&
        insn.memAccess.every((m) => m.base === "sp" && m.index === null);

      if (isRegPush) {
        invalidateOverlappingStackVals(next.stackVals, -nextDepth, -nextDepth + 8);
        const pushed = normalizeX64Reg(insn.readsRegs[0]!);
        if (isCalleeSaved("x86_64", pushed)) {
          next.savedSlots.set(nextDepth, pushed);
        } else {
          next.stackVals.set(nextDepth, degradeForStackSpill(getReg(state, isa, pushed, curDepth)));
        }
        return finalizeStep(next);
      }
      if (isX64Push) {
        // Memory `push [reg]` / `push [rsp]` or immediate `push imm`: pushes a loaded/immediate value,
        // NEVER saves a callee-saved register or copies `reg`'s pointer provenance.
        invalidateOverlappingStackVals(next.stackVals, -nextDepth, -nextDepth + 8);
        invalidateOverlappingSavedSlots(next.savedSlots, -nextDepth, -nextDepth + 8);
        if (insn.immediate !== null && !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite")) {
          next.stackVals.set(nextDepth, { kind: "const", value: insn.immediate });
        }
        return finalizeStep(next);
      }
      if (isRegPop) {
        const popped = normalizeX64Reg(insn.writesRegs[0]!);
        next.savedSlots.delete(curDepth);
        const reloaded = state.stackVals.get(curDepth);
        next.stackVals.delete(curDepth);
        if (next.cmpFact !== null && next.cmpFact.reg === popped) next.cmpFact = null;
        invalidateCstrBytesForIdx(next, popped);
        next.regs.set(popped, reloaded ?? VAL_TOP);
        return finalizeStep(next);
      }
      if (isArm64SpStpStr && insn.opWidth >= 64) {
        const ma = insn.memAccess[0]!;
        // `decodeArm64Leaf` expresses `ma.disp` relative to OLD SP (`curDepth`) for all three
        // addressing modes: pre-index folds the writeback offset into `ma.disp`, post-index sets
        // `ma.disp = 0`, and non-writeback sets `ma.disp = imm`.
        const off0 = curDepth - ma.disp;
        const storeBytes = insn.opName === "stp" ? ma.width * 2 : ma.width;
        const activeDepth = insn.writeback === "pre" ? nextDepth : curDepth;
        // Only treat as an in-frame callee-saved spill if strictly within allocated frame [-activeDepth, 0).
        const strictlyInFrame = off0 <= activeDepth && off0 - storeBytes >= 0;
        if (strictlyInFrame && insn.opName === "stp" && insn.readsRegs.length >= 2) {
          const r0 = normalizeArm64Reg(insn.readsRegs[0]!);
          const r1 = normalizeArm64Reg(insn.readsRegs[1]!);
          if (isCalleeSaved("aarch64", r0) && isCalleeSaved("aarch64", r1)) {
            invalidateOverlappingStackVals(next.stackVals, -off0, -off0 + storeBytes);
            next.savedSlots.set(off0, r0);
            next.savedSlots.set(off0 - ma.width, r1);
            return finalizeStep(next);
          }
        } else if (strictlyInFrame && insn.opName === "str" && insn.readsRegs.length >= 1) {
          const r0 = normalizeArm64Reg(insn.readsRegs[0]!);
          if (isCalleeSaved("aarch64", r0)) {
            invalidateOverlappingStackVals(next.stackVals, -off0, -off0 + storeBytes);
            next.savedSlots.set(off0, r0);
            return finalizeStep(next);
          }
        }
      }

      // Register-indexed memory BTS/BTR/BTC adds signed `floor(bit_offset / opWidth) * (opWidth / 8)`
      // to the base address, which can land arbitrarily far outside the base region; fail closed.
      if (
        isa === "x86_64" &&
        insn.opClass === "bittest" &&
        insn.srcReg !== null &&
        insn.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite")
      ) {
        if (enforceChecks) {
          totalStoresChecked += 1;
          return fail(
            "core-unproved-store",
            insn.offset,
            `register-indexed memory bit-test '${insn.opName}' at 0x${insn.offset.toString(16)} applies a signed bit-offset address displacement not proved in bounds`,
          );
        }
        next.stackVals.clear();
        next.savedSlots.clear();
        next.cmpFact = null;
        return finalizeStep(next);
      }

      // Check EVERY memory store instruction against the closed writable region set.
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        if (ma.kind === "write" || ma.kind === "readwrite") {
          // Separate EA base depth from active stack-frame depth:
          // - x86-64 `pop [rsp + disp]` increments RSP BEFORE computing EA (`addrBaseDepth = nextDepth`, frame = `[-nextDepth, 0)`).
          // - AArch64 pre-index `str/stp [sp, #imm]!` already folds `#imm` into `ma.disp` relative to OLD SP (`addrBaseDepth = curDepth`),
          //   while the pre-indexed frame at the moment of the store is `[-nextDepth, 0)` (`storeCheckDepth = nextDepth`).
          // - AArch64 post-index `str/stp [sp], #imm` emits `ma.disp = 0` relative to OLD SP (`addrBaseDepth = curDepth`, frame = `[-curDepth, 0)`).
          const addrBaseDepth = isX64Pop ? nextDepth : curDepth;
          const storeCheckDepth =
            isX64Pop || (isa === "aarch64" && insn.writeback === "pre" && ma.base === "sp")
              ? nextDepth
              : curDepth;
          const addr = evalMemAddr(
            isa,
            ma.base,
            ma.index,
            ma.scale,
            ma.disp,
            ma.ripRelative,
            state,
            addrBaseDepth,
            insn.offset,
            insn.length,
          );
          if (enforceChecks) {
            totalStoresChecked += 1;
            const chk = checkWritableRange(addr, ma.width, storeCheckDepth, state.savedSlots, state.liveAllocs);
            if (!chk.ok) {
              return fail(
                "core-unproved-store",
                insn.offset,
                `store '${insn.opName}' at 0x${insn.offset.toString(16)} failed write safety: ${chk.reason}`,
              );
            }
          }
          // Unconditionally clear EVERY tracked stack slot and saved slot overlapping this store before recording any exact slot.
          if (addr.kind === "ptr" && addr.region === "stack") {
            invalidateOverlappingStackVals(next.stackVals, addr.lo, addr.hi + ma.width);
            invalidateOverlappingSavedSlots(next.savedSlots, addr.lo, addr.hi + ma.width);
            if (
              addr.lo === addr.hi &&
              ma.width === 8 &&
              (insn.opName === "mov" || insn.opName === "str") &&
              insn.srcReg !== null
            ) {
              next.stackVals.set(-addr.lo, degradeForStackSpill(getReg(state, isa, insn.srcReg, curDepth)));
            }
          } else if (addr.kind !== "ptr") {
            next.stackVals.clear();
            next.savedSlots.clear();
          }
        }
      }

      // Track abstract register transfer for loads, LEA, MOV, and simple integer/pointer arithmetic.
      const op = insn.opName;
      const dst = insn.dstReg !== null ? normReg(isa, insn.dstReg) : null;

      if (op === "cmp" || op === "test" || op === "subs" || op === "tst") {
        // Record branch-guard comparison fact ONLY on full 64-bit unmasked, unmodified comparisons,
        // plus exact x86-64 `cmp byte [argv_str(id) + idxReg], 0` NUL-terminator checks.
        if (
          isa === "x86_64" &&
          op === "cmp" &&
          insn.immediate === 0 &&
          insn.memAccess.length === 1 &&
          insn.memAccess[0]!.kind === "read" &&
          insn.memAccess[0]!.width === 1 &&
          insn.memAccess[0]!.base !== null &&
          insn.memAccess[0]!.index !== null &&
          insn.memAccess[0]!.scale === 1 &&
          insn.memAccess[0]!.disp === 0 &&
          !insn.memAccess[0]!.ripRelative
        ) {
          const ma = insn.memAccess[0]!;
          const baseVal = getReg(state, isa, ma.base!, curDepth);
          const idxReg = normReg(isa, ma.index!);
          const idxVal = getReg(state, isa, ma.index!, curDepth);
          if (
            baseVal.kind === "ptr" &&
            baseVal.region === "argv_str" &&
            baseVal.lo === 0 &&
            baseVal.hi === 0 &&
            isValidCstrScanIdx(idxVal, baseVal.allocId)
          ) {
            next.cmpFact = makeCmpFact(idxReg, 0, false, baseVal.allocId);
          } else {
            next.cmpFact = null;
          }
        } else if (
          op === "test" &&
          insn.memAccess.length === 0 &&
          insn.opWidth === 64 &&
          insn.immediate === null &&
          insn.readsRegs.length === 2 &&
          normReg(isa, insn.readsRegs[0]!) === normReg(isa, insn.readsRegs[1]!)
        ) {
          next.cmpFact = makeCmpFact(normReg(isa, insn.readsRegs[0]!), 0, true);
        } else if (
          (op === "cmp" || op === "subs") &&
          insn.memAccess.length === 0 &&
          insn.opWidth === 64 &&
          insn.srcWidth === 64 &&
          !insn.operandModifier &&
          insn.readsRegs.length >= 1
        ) {
          const r0 = normReg(isa, insn.readsRegs[0]!);
          if (insn.immediate !== null && insn.readsRegs.length === 1) {
            next.cmpFact = makeCmpFact(r0, insn.immediate, false);
          } else if (insn.immediate === null && insn.readsRegs.length === 2) {
            const r1Val = getReg(state, isa, insn.readsRegs[1]!, curDepth);
            next.cmpFact = r1Val.kind === "const" ? makeCmpFact(r0, r1Val.value, false) : null;
          } else {
            next.cmpFact = null;
          }
        } else {
          next.cmpFact = null;
        }
      } else if (killsCmpFact(isa, insn)) {
        next.cmpFact = null;
      }

      // First invalidate EVERY non-SP/non-XZR register in `insn.writesRegs` (sound for multi-reg writes:
      // XCHG, XADD, CMPXCHG, MUL, DIV, CPUID, LDP, pre/post-index writeback, etc.).
      const writtenNonSp: string[] = [];
      for (let wi = 0; wi < insn.writesRegs.length; wi++) {
        const w = normReg(isa, insn.writesRegs[wi]!);
        if (w !== "rsp" && w !== "sp" && w !== "xzr") {
          if (!writtenNonSp.includes(w)) writtenNonSp.push(w);
          next.regs.set(w, VAL_TOP);
          if (next.cmpFact !== null && next.cmpFact.reg === w) {
            next.cmpFact = null;
          }
          // Invalidate any `cstr_byte` in registers or stack slots whose index register `w` just changed.
          invalidateCstrBytesForIdx(next, w);
        }
      }

      // Only refine an abstract value when the instruction writes strictly one non-SP register (`dst`).
      if (writtenNonSp.length === 1 && dst !== null && writtenNonSp[0] === dst) {
        const isNarrowX64 = isa === "x86_64" && insn.opWidth < 64;
        const is32BitZeroExtX64 = isa === "x86_64" && insn.opWidth === 32;
        const isNarrowArm64 = isa === "aarch64" && insn.opWidth < 64;

        if (op === "lea" && insn.memAccess.length === 1) {
          if (!isNarrowX64) {
            const ma = insn.memAccess[0]!;
            next.regs.set(
              dst,
              evalMemAddr(isa, ma.base, ma.index, ma.scale, ma.disp, ma.ripRelative, state, curDepth, insn.offset, insn.length, rodataBaseVa, rodataEndVa),
            );
          }
        } else if (isa === "aarch64" && (op === "adrp" || op === "adr") && insn.immediate !== null) {
          const targetVa =
            op === "adrp"
              ? Math.floor((CORE_BASE_VA + insn.offset) / 4096) * 4096 + insn.immediate
              : CORE_BASE_VA + insn.offset + insn.immediate;
          next.regs.set(dst, resolvePcRelRodata(targetVa, rodataBaseVa, rodataEndVa));
        } else if (
          (op === "mov" || op === "movzx" || op === "movz" || op === "ldr" || op === "ldrb") &&
          insn.memAccess.length === 1 &&
          insn.memAccess[0]!.kind === "read"
        ) {
          const ma = insn.memAccess[0]!;
          const addr = evalMemAddr(isa, ma.base, ma.index, ma.scale, ma.disp, ma.ripRelative, state, curDepth, insn.offset, insn.length);
          if (
            isa === "aarch64" &&
            op === "ldrb" &&
            ma.base !== null &&
            ma.index !== null &&
            ma.scale === 1 &&
            ma.disp === 0
          ) {
            const baseVal = getReg(state, isa, ma.base, curDepth);
            const idxReg = normReg(isa, ma.index);
            const idxVal = getReg(state, isa, ma.index, curDepth);
            if (
              baseVal.kind === "ptr" &&
              baseVal.region === "argv_str" &&
              baseVal.lo === 0 &&
              baseVal.hi === 0 &&
              isValidCstrScanIdx(idxVal, baseVal.allocId)
            ) {
              next.regs.set(dst, { kind: "cstr_byte", strId: baseVal.allocId, idxReg });
            } else {
              next.regs.set(dst, { kind: "interval", lo: 0, hi: 255 });
            }
          } else if (!isNarrowX64 && !isNarrowArm64 && addr.kind === "ptr" && addr.region === "context" && addr.lo === addr.hi && ma.width === 8) {
            if (addr.lo === HOST_CONTEXT_LAYOUT.scratchPtrOffset) {
              next.regs.set(dst, { kind: "ptr", region: "scratch", lo: 0, hi: 0, allocId: -1 });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.scratchLenOffset) {
              next.regs.set(dst, { kind: "const", value: XPLAT_112K_LAYOUT.scratchBytes });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.argvPtrOffset || addr.lo === HOST_CONTEXT_LAYOUT.envpPtrOffset) {
              next.regs.set(dst, { kind: "ptr", region: "argv_table", lo: 0, hi: 0, allocId: -1 });
            }
          } else if (
            !isNarrowX64 &&
            !isNarrowArm64 &&
            ma.width === 8 &&
            ma.base !== null &&
            getReg(state, isa, ma.base, curDepth).kind === "ptr" &&
            (getReg(state, isa, ma.base, curDepth) as { readonly region: MemoryRegion }).region === "argv_table"
          ) {
            let sid = strIdByLoadOffset.get(insn.offset);
            if (sid === undefined) {
              sid = nextStrId;
              nextStrId += 1;
              strIdByLoadOffset.set(insn.offset, sid);
            }
            // Scrub any prior NUL-scan length facts bound to `sid` so a reloaded argv/envp string
            // at the same loop load site can never inherit a previous string's length.
            for (const [rk, rv] of next.regs) {
              if (
                (rv.kind === "cstr_bound" || rv.kind === "cstr_lt" || rv.kind === "cstr_byte") &&
                rv.strId === sid
              ) {
                next.regs.set(rk, VAL_TOP);
              }
            }
            for (const [sk, sv] of next.stackVals) {
              if (
                (sv.kind === "cstr_bound" || sv.kind === "cstr_lt" || sv.kind === "cstr_byte") &&
                sv.strId === sid
              ) {
                next.stackVals.set(sk, VAL_TOP);
              }
            }
            next.regs.set(dst, { kind: "ptr", region: "argv_str", lo: 0, hi: 0, allocId: sid });
          } else if (!isNarrowX64 && !isNarrowArm64 && addr.kind === "ptr" && addr.region === "stack" && addr.lo === addr.hi && ma.width === 8) {
            next.regs.set(dst, state.stackVals.get(-addr.lo) ?? VAL_TOP);
          } else if (ma.width === 1 && (op === "movzx" || op === "ldrb") && (!isNarrowX64 || is32BitZeroExtX64)) {
            // Only 32-bit/64-bit `movzx` (and AArch64 `ldrb`) zero-extend the full 64-bit register;
            // 16-bit x86-64 `movzx r16, m8` (`66 0f b6`) leaves upper 48 bits untouched.
            next.regs.set(dst, { kind: "interval", lo: 0, hi: 255 });
          } else if (ma.width === 2 && op === "movzx" && (!isNarrowX64 || is32BitZeroExtX64)) {
            next.regs.set(dst, { kind: "interval", lo: 0, hi: 65535 });
          }
        } else if (
          (op === "mov" || op === "movz") &&
          insn.opClass === "mov" &&
          insn.memAccess.length === 0 &&
          !isVecOrFpReg(dst) &&
          (insn.srcReg === null || !isVecOrFpReg(normReg(isa, insn.srcReg)))
        ) {
          if (isNarrowX64 || isNarrowArm64) {
            if ((is32BitZeroExtX64 || isNarrowArm64) && insn.srcReg === null && insn.immediate !== null) {
              next.regs.set(dst, { kind: "const", value: insn.immediate >>> 0 });
            } else if ((is32BitZeroExtX64 || isNarrowArm64) && insn.srcReg !== null) {
              const sv = getReg(state, isa, insn.srcReg, curDepth);
              const sb = valBounds(sv);
              if (sb !== null && sb.lo >= 0 && sb.hi <= 0xffff_ffff) {
                next.regs.set(dst, sv);
              }
            }
          } else if (insn.srcReg !== null) {
            next.regs.set(dst, getReg(state, isa, insn.srcReg, curDepth));
          } else if (insn.immediate !== null) {
            next.regs.set(dst, { kind: "const", value: insn.immediate });
          }
        } else if (
          isa === "x86_64" &&
          op === "xor" &&
          insn.memAccess.length === 0 &&
          insn.srcReg !== null &&
          normReg("x86_64", insn.srcReg) === dst &&
          (!isNarrowX64 || is32BitZeroExtX64)
        ) {
          next.regs.set(dst, { kind: "const", value: 0 });
        } else if (
          isa === "aarch64" &&
          op === "eor" &&
          insn.memAccess.length === 0 &&
          insn.srcReg !== null &&
          insn.srcReg2 !== null &&
          normReg("aarch64", insn.srcReg) === normReg("aarch64", insn.srcReg2) &&
          !insn.operandModifier
        ) {
          next.regs.set(dst, { kind: "const", value: 0 });
        } else if (op === "add" || op === "adds") {
          if (!isNarrowX64 && !isNarrowArm64) {
            const lhs = insn.srcReg !== null && isa === "aarch64" ? getReg(state, isa, insn.srcReg, curDepth) : getReg(state, isa, dst, curDepth);
            if (insn.immediate !== null && (isa === "x86_64" ? insn.srcReg === null : insn.srcReg2 === null)) {
              next.regs.set(dst, addOffset(lhs, insn.immediate, insn.immediate));
            } else {
              const rhsReg = isa === "aarch64" ? insn.srcReg2 : insn.srcReg;
              if (rhsReg !== null) {
                const rawRhs = getReg(state, isa, rhsReg, curDepth);
                const rhs = isa === "aarch64" ? applyArm64Src2Modifier(rawRhs, insn) : rawRhs;
                next.regs.set(dst, addAbsVals(lhs, rhs));
              }
            }
          }
        } else if (op === "sub" || op === "subs") {
          if (
            isa === "x86_64" &&
            insn.srcReg !== null &&
            normReg("x86_64", insn.srcReg) === dst &&
            insn.memAccess.length === 0 &&
            (!isNarrowX64 || is32BitZeroExtX64)
          ) {
            next.regs.set(dst, { kind: "const", value: 0 });
          } else if (
            isa === "aarch64" &&
            insn.srcReg !== null &&
            insn.srcReg2 !== null &&
            normReg("aarch64", insn.srcReg) === normReg("aarch64", insn.srcReg2) &&
            !insn.operandModifier
          ) {
            next.regs.set(dst, { kind: "const", value: 0 });
          } else if (!isNarrowX64 && !isNarrowArm64) {
            const lhs = insn.srcReg !== null && isa === "aarch64" ? getReg(state, isa, insn.srcReg, curDepth) : getReg(state, isa, dst, curDepth);
            if (insn.immediate !== null && (isa === "x86_64" ? insn.srcReg === null : insn.srcReg2 === null)) {
              next.regs.set(dst, addOffset(lhs, -insn.immediate, -insn.immediate));
            } else {
              const rhsReg = isa === "aarch64" ? insn.srcReg2 : insn.srcReg;
              if (rhsReg !== null) {
                const rawRhs = getReg(state, isa, rhsReg, curDepth);
                const rhs = isa === "aarch64" ? applyArm64Src2Modifier(rawRhs, insn) : rawRhs;
                next.regs.set(dst, subAbsVals(lhs, rhs));
              }
            }
          }
        } else if (op === "inc" && !isNarrowX64) {
          next.regs.set(dst, addOffset(getReg(state, isa, dst, curDepth), 1, 1));
        } else if (op === "dec" && !isNarrowX64) {
          next.regs.set(dst, addOffset(getReg(state, isa, dst, curDepth), -1, -1));
        } else if (op === "and" && insn.immediate !== null && insn.immediate >= 0 && (!isNarrowX64 || is32BitZeroExtX64)) {
          next.regs.set(dst, { kind: "interval", lo: 0, hi: insn.immediate });
        }
      }

      return finalizeStep(next);
    };

    // Fixpoint iteration with widening on loop headers.
    while (wlHead < worklist.length) {
      const idx = worklist[wlHead]!;
      wlHead += 1;
      inQueue.delete(idx);

      const visits = (visitCounts.get(idx) ?? 0) + 1;
      visitCounts.set(idx, visits);
      if (visits > MAX_ITERS_PER_FN) {
        return fail(
          "core-write-safety-nonconvergent",
          insns[idx]!.offset,
          `write-safety abstract interpretation exceeded ${String(MAX_ITERS_PER_FN)} iterations at 0x${insns[idx]!.offset.toString(16)}`,
        );
      }

      const state = inStates.get(idx)!;
      const stepRes = stepInsn(idx, state, false);
      if ("ok" in stepRes) return stepRes;
      const outState = stepRes.next;
      const insn = insns[idx]!;
      const succs = succMap.get(idx) ?? [];

      for (let si = 0; si < succs.length; si++) {
        const sIdx = succs[si]!;
        let edgeState = outState;
        if (insn.branchKind === "jcc") {
          const takenIdx = indexByOffset.get(insn.branchTarget as number)!;
          if (succs.length === 2) {
            if (isa === "aarch64" && (insn.opName === "cbz" || insn.opName === "cbnz")) {
              edgeState = refineOnCbz(outState, isa, insn, sIdx === takenIdx);
            } else if (insn.condition !== null) {
              edgeState = refineOnBranch(outState, insn.condition, sIdx === takenIdx);
            }
          }
        }

        const prevIn = inStates.get(sIdx);
        if (prevIn === undefined) {
          inStates.set(sIdx, cloneState(edgeState));
          if (!inQueue.has(sIdx)) {
            worklist.push(sIdx);
            inQueue.add(sIdx);
          }
        } else if ((predCount.get(sIdx) ?? 0) <= 1) {
          // Single-predecessor node (e.g. immediately after a branch guard): preserve exact narrowed state without widening.
          if (!stateEquals(edgeState, prevIn)) {
            inStates.set(sIdx, cloneState(edgeState));
            if (!inQueue.has(sIdx)) {
              worklist.push(sIdx);
              inQueue.add(sIdx);
            }
          }
        } else {
          const useWiden = (visitCounts.get(sIdx) ?? 0) >= WIDEN_THRESHOLD;
          const merged = joinStates(prevIn, edgeState, useWiden);
          if (!stateEquals(merged, prevIn)) {
            inStates.set(sIdx, merged);
            if (!inQueue.has(sIdx)) {
              worklist.push(sIdx);
              inQueue.add(sIdx);
            }
          }
        }
      }
    }

    // Final verification pass: check every store and every host output buffer at the converged sound fixpoint!
    for (const [idx, state] of inStates) {
      const checkRes = stepInsn(idx, state, true);
      if ("ok" in checkRes) return checkRes;
    }
  }

  return {
    ok: true,
    isa,
    writeSafety: "proved-in-bounds",
    storesChecked: totalStoresChecked,
    hostBuffersChecked: totalHostBuffersChecked,
  };
}
