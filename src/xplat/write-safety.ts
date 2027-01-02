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
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import {
  isPureScalarStructParam,
  type IntLimit,
  type RoutineContract,
  type SpanExpr,
} from "../catalog/schema.ts";
import { limitValue } from "../verify/contract-check.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import { MAX_TRACKED } from "../verify/domain.ts";
import { profileById } from "../verify/isa-profile.ts";
import { arm64ProfileById } from "../verify/isa-arm64.ts";
import {
  checkX64StringSpatialBounds,
  maySetDirectionFlagInsn,
  parseX64StringOp,
  type X64StringExcludedRange,
  type X64StringPtrRegionBound,
} from "../verify/x64-string-bounds.ts";

import {
  HOST_CONTEXT_EXTENSION_RESERVE_BYTES,
  HOST_CONTEXT_LAYOUT,
  XPLAT_112K_LAYOUT,
  isReadOnlyHostOpenFlags,
  resolveAllowedHostSlots,
  resolvePortableLayout,
  slotIndexFromOffset,
  type HostSlotSpec,
} from "./host-abi.ts";
import {
  HOST_APP_INFO_LAYOUT,
  XPLAT_GUI_V1_LAYOUT,
  hasAppV1Profile,
  resolveHostSlotsWithProfiles,
} from "./app-v1.ts";
import type { IsaId } from "./targets.ts";
import {
  MAX_PORTABLE_CORE_INSNS,
  MAX_PORTABLE_PLACED_SLICE_INSNS,
  verifyCore,
  type PlacedCoreRange,
  type VerifyCoreOptions,
} from "./verify-core.ts";

export type MemoryRegion =
  | "stack"
  | "caller_stack"
  | "scratch"
  | "context"
  | "rodata"
  | "alloc"
  | "alloc_ro"
  | "argv_table"
  | "argv_str";

export type VerifyWriteSafetyOptions = VerifyCoreOptions & {
  /**
   * When `true`, fail closed on ALL explicit and implicit memory reads (including RMW,
   * pair/vector widths, indirect catalog reads, and uninitialized stack reads).
   */
  readonly strictReadSafety?: boolean;
  /** Readable HostContext byte length (`64` base v1, `128` for `app-v1`). */
  readonly contextBytes?: number;
  /** Exact mapped readable `.rodata` byte length (`<= 16 KiB` in base v1, `<= 1 MiB` in `app-v1`). */
  readonly actualRodataBytes?: number;
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1` for 256 KiB code / 1 MiB rodata). */
  readonly layout?: string;
  /** Override distance from `core_base` to `rodata_base` (defaults to `0x14000` for `xplat-112k-v1`, `0x40000` for `xplat-large-v1`, `0x1000000` for `xplat-gui-v1`). */
  readonly rodataOffsetFromCore?: number;
  /** Override maximum readable `.rodata` byte length (alias for `actualRodataBytes`). */
  readonly rodataLimitBytes?: number;
  /** Pre-verified placed catalog routine contracts keyed by `entryOffset`. */
  readonly placedContracts?: ReadonlyMap<number, RoutineContract>;
};

export type AbsVal =
  | { readonly kind: "const"; readonly value: number }
  | { readonly kind: "interval"; readonly lo: number; readonly hi: number }
  | { readonly kind: "ptr"; readonly region: MemoryRegion; readonly lo: number; readonly hi: number; readonly allocId: number }
  | { readonly kind: "alloc_result"; readonly allocId: number; readonly minSize: number; readonly readOnly?: boolean }
  | { readonly kind: "cstr_bound"; readonly strId: number }
  | { readonly kind: "cstr_lt"; readonly strId: number }
  | { readonly kind: "cstr_byte"; readonly strId: number; readonly idxReg: string }
  | { readonly kind: "cstr_byte_sub"; readonly strId: number; readonly ptrReg: string; readonly subImm: number }
  | { readonly kind: "cstr_ptr_lt"; readonly strId: number }
  | { readonly kind: "table_count"; readonly table: "argv" | "envp" }
  | { readonly kind: "table_idx"; readonly table: "argv" | "envp" }
  | { readonly kind: "undef" }
  | { readonly kind: "top" };

export type WriteSafetySuccess = {
  readonly ok: true;
  readonly isa: IsaId;
  readonly writeSafety: "proved-in-bounds";
  readonly storesChecked: number;
  readonly readsChecked: number;
  readonly hostBuffersChecked: number;
  readonly contractCallsChecked: number;
  /**
   * True iff every reachable `host_open` call site in the verified core passes a proved
   * constant read-only `HOST_OPEN_FLAGS` value (`RDONLY` or `RDONLY | NOFOLLOW`).
   */
  readonly hostOpenReadOnly: boolean;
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
const MAX_ITERS_PER_FN = 256;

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
  "bt", "bts", "btr", "btc", "xadd", "cmpxchg", "cmpxchg16b",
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
    return a.allocId === b.allocId && a.minSize === b.minSize && (a.readOnly === true) === (b.readOnly === true);
  }
  if ((a.kind === "cstr_bound" && b.kind === "cstr_bound") || (a.kind === "cstr_lt" && b.kind === "cstr_lt")) {
    return a.strId === b.strId;
  }
  if (a.kind === "cstr_byte" && b.kind === "cstr_byte") {
    return a.strId === b.strId && a.idxReg === b.idxReg;
  }
  if (a.kind === "cstr_byte_sub" && b.kind === "cstr_byte_sub") {
    return a.strId === b.strId && a.ptrReg === b.ptrReg && a.subImm === b.subImm;
  }
  if (a.kind === "cstr_ptr_lt" && b.kind === "cstr_ptr_lt") return a.strId === b.strId;
  if (a.kind === "table_count" && b.kind === "table_count") return a.table === b.table;
  if (a.kind === "table_idx" && b.kind === "table_idx") return a.table === b.table;
  return true;
}

function cursorAllocId(id: number): number {
  return id < 0 ? id : -(id + 1000);
}

function sameArgvStrFamily(a: number, b: number): boolean {
  return cursorAllocId(a) === cursorAllocId(b);
}

function joinVal(a: AbsVal, b: AbsVal): AbsVal {
  if (valEquals(a, b)) return a;
  if (a.kind === "top" || b.kind === "top") return VAL_TOP;
  if (a.kind === "undef" || b.kind === "undef") return VAL_UNDEF;
  if (a.kind === "cstr_ptr_lt" && b.kind === "ptr" && b.region === "argv_str" && b.lo === 0 && b.hi === 0 && sameArgvStrFamily(a.strId, b.allocId)) {
    const id = a.strId < 0 || b.allocId < 0 ? cursorAllocId(b.allocId) : b.allocId;
    return { kind: "ptr", region: "argv_str", lo: 0, hi: 0, allocId: id };
  }
  if (b.kind === "cstr_ptr_lt" && a.kind === "ptr" && a.region === "argv_str" && a.lo === 0 && a.hi === 0 && sameArgvStrFamily(b.strId, a.allocId)) {
    const id = b.strId < 0 || a.allocId < 0 ? cursorAllocId(a.allocId) : a.allocId;
    return { kind: "ptr", region: "argv_str", lo: 0, hi: 0, allocId: id };
  }
  if (
    a.kind === "ptr" && b.kind === "ptr" &&
    a.region === "argv_str" && b.region === "argv_str" &&
    a.lo === 0 && a.hi === 0 && b.lo === 0 && b.hi === 0 &&
    sameArgvStrFamily(a.allocId, b.allocId)
  ) {
    return { kind: "ptr", region: "argv_str", lo: 0, hi: 0, allocId: cursorAllocId(a.allocId) };
  }
  if (a.kind === "table_count" && b.kind === "table_count" && a.table === b.table) return a;
  if (a.kind === "table_idx" && b.kind === "table_idx" && a.table === b.table) return a;
  if (
    (a.kind === "table_idx" && ((b.kind === "const" && b.value >= 0) || (b.kind === "interval" && b.lo >= 0))) ||
    (b.kind === "table_idx" && ((a.kind === "const" && a.value >= 0) || (a.kind === "interval" && a.lo >= 0)))
  ) {
    return { kind: "interval", lo: 0, hi: INF };
  }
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
  if (
    a.kind === "alloc_result" &&
    b.kind === "alloc_result" &&
    a.allocId === b.allocId &&
    (a.readOnly === true) === (b.readOnly === true)
  ) {
    return {
      kind: "alloc_result",
      allocId: a.allocId,
      minSize: Math.min(a.minSize, b.minSize),
      ...(a.readOnly === true ? { readOnly: true } : {}),
    };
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
  if (v.kind === "cstr_ptr_lt" && deltaLo === 1 && deltaHi === 1) {
    return { kind: "ptr", region: "argv_str", lo: 0, hi: 0, allocId: cursorAllocId(v.strId) };
  }
  if (v.kind === "table_idx" && deltaLo >= 0) {
    return { kind: "interval", lo: clampLo(deltaLo), hi: INF };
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
    const lo = clampLo(ab.lo + bb.lo);
    const hi = clampHi(ab.hi + bb.hi);
    if (ab.lo === ab.hi && bb.lo === bb.hi && lo === hi && Number.isSafeInteger(lo)) {
      return { kind: "const", value: lo };
    }
    return { kind: "interval", lo, hi };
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
    const lo = clampLo(ab.lo - bb.hi);
    const hi = clampHi(ab.hi - bb.lo);
    if (ab.lo === ab.hi && bb.lo === bb.hi && lo === hi && Number.isSafeInteger(lo)) {
      return { kind: "const", value: lo };
    }
    return { kind: "interval", lo, hi };
  }
  return VAL_TOP;
}

function scaleInterval(v: AbsVal, scale: number): { readonly lo: number; readonly hi: number } | null {
  const b = valBounds(v);
  if (b === null) return null;
  if (scale >= 0) return { lo: b.lo * scale, hi: b.hi * scale };
  return { lo: b.hi * scale, hi: b.lo * scale };
}

/** Sound multiplication by a positive constant (`1 <= c <= MAX_TRACKED_INT`), overflow-checked. */
function mulByPosConstAbsVal(v: AbsVal, c: number): AbsVal {
  if (!Number.isInteger(c) || c < 1 || c > MAX_TRACKED_INT) return VAL_TOP;
  const b = valBounds(v);
  if (b === null || !Number.isFinite(b.lo) || !Number.isFinite(b.hi)) return VAL_TOP;
  const lo = b.lo * c;
  const hi = b.hi * c;
  if (!Number.isFinite(lo) || !Number.isFinite(hi) || lo < -MAX_TRACKED_INT || hi > MAX_TRACKED_INT) {
    return VAL_TOP;
  }
  return lo === hi ? { kind: "const", value: lo } : { kind: "interval", lo, hi };
}

/** Sound left-shift by a small non-negative constant (`0 <= shift <= 20`) on non-negative bounds. */
function shlByConstAbsVal(v: AbsVal, shift: number): AbsVal {
  if (!Number.isInteger(shift) || shift < 0 || shift > 20) return VAL_TOP;
  const b = valBounds(v);
  if (b === null || !Number.isFinite(b.lo) || !Number.isFinite(b.hi) || b.lo < 0) return VAL_TOP;
  const mult = 1 << shift;
  const lo = b.lo * mult;
  const hi = b.hi * mult;
  if (!Number.isFinite(lo) || !Number.isFinite(hi) || hi > MAX_TRACKED_INT) return VAL_TOP;
  return lo === hi ? { kind: "const", value: lo } : { kind: "interval", lo, hi };
}

/** Returns true iff abstract value `sub` is subsumed by `sup` (`sub <= sup` in the lattice). */
function isSubVal(sub: AbsVal, sup: AbsVal): boolean {
  if (valEquals(sub, sup)) return true;
  if (sup.kind === "top") return true;
  if (sup.kind === "undef") return sub.kind !== "top";
  if (sub.kind === "undef") return false;
  if (sub.kind === "const" && sup.kind === "interval") {
    return sub.value >= sup.lo && sub.value <= sup.hi;
  }
  if (sub.kind === "interval" && sup.kind === "interval") {
    return sub.lo >= sup.lo && sub.hi <= sup.hi;
  }
  if (sub.kind === "ptr" && sup.kind === "ptr" && sub.region === sup.region && sub.allocId === sup.allocId) {
    return sub.lo >= sup.lo && sub.hi <= sup.hi;
  }
  if (
    sub.kind === "alloc_result" &&
    sup.kind === "alloc_result" &&
    sub.allocId === sup.allocId &&
    (sub.readOnly === true) === (sup.readOnly === true)
  ) {
    return sub.minSize >= sup.minSize;
  }
  if (
    sub.kind === "ptr" && sup.kind === "ptr" &&
    sub.region === "argv_str" && sup.region === "argv_str" &&
    sub.lo === 0 && sub.hi === 0 && sup.lo === 0 && sup.hi === 0 &&
    sup.allocId < 0 && sameArgvStrFamily(sub.allocId, sup.allocId)
  ) {
    return true;
  }
  if (
    sub.kind === "cstr_ptr_lt" &&
    sup.kind === "ptr" &&
    sup.region === "argv_str" &&
    sup.lo === 0 &&
    sup.hi === 0 &&
    (sub.strId === sup.allocId || (sup.allocId < 0 && sameArgvStrFamily(sub.strId, sup.allocId)))
  ) {
    return true;
  }
  if ((sub.kind === "cstr_lt" && sup.kind === "cstr_bound" && sub.strId === sup.strId) || (sub.kind === "const" && sub.value === 0 && sup.kind === "cstr_bound")) {
    return true;
  }
  if (sub.kind === "table_idx" && sup.kind === "interval" && sup.lo <= 0 && sup.hi === INF) {
    return true;
  }
  return false;
}

type CmpFact = {
  readonly reg: string;
  readonly rhsConst: number | null;
  readonly rhsHiBound: number | null;
  readonly rhsNonNeg: boolean;
  readonly rhsTableCount: "argv" | "envp" | null;
  readonly isTestSelf: boolean;
  readonly cstrStrId: number;
  readonly cstrPtrStrId: number;
  readonly cstrPtrMode: "nul_test" | "shifted_range" | null;
  readonly cmpArgcConst: number | null;
  readonly sub32NsHi: number | null;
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

function makeCmpFact(
  reg: string,
  rhsConst: number | null,
  isTestSelf: boolean,
  cstrStrId: number = -1,
  rhsTableCount: "argv" | "envp" | null = null,
  cstrPtrStrId: number = -1,
  cmpArgcConst: number | null = null,
  sub32NsHi: number | null = null,
  rhsHiBound: number | null = null,
  rhsNonNeg: boolean = false,
  cstrPtrMode: "nul_test" | "shifted_range" | null = null,
): CmpFact {
  return {
    reg,
    rhsConst,
    rhsHiBound,
    rhsNonNeg,
    rhsTableCount,
    isTestSelf,
    cstrStrId,
    cstrPtrStrId,
    cstrPtrMode,
    cmpArgcConst,
    sub32NsHi,
  };
}

function cmpFactEquals(ac: CmpFact | null, bc: CmpFact | null): boolean {
  if (ac === null && bc === null) return true;
  if (ac === null || bc === null) return false;
  return (
    ac.reg === bc.reg &&
    ac.rhsConst === bc.rhsConst &&
    ac.rhsHiBound === bc.rhsHiBound &&
    ac.rhsNonNeg === bc.rhsNonNeg &&
    ac.rhsTableCount === bc.rhsTableCount &&
    ac.isTestSelf === bc.isTestSelf &&
    ac.cstrStrId === bc.cstrStrId &&
    ac.cstrPtrStrId === bc.cstrPtrStrId &&
    ac.cstrPtrMode === bc.cstrPtrMode &&
    ac.cmpArgcConst === bc.cmpArgcConst &&
    ac.sub32NsHi === bc.sub32NsHi
  );
}

function isValidCstrScanIdx(val: AbsVal, strId: number): boolean {
  return (val.kind === "cstr_bound" && val.strId === strId) || (val.kind === "const" && val.value === 0);
}

function degradeForStackSpill(val: AbsVal): AbsVal {
  if (val.kind === "cstr_byte") return { kind: "interval", lo: 0, hi: 255 };
  if (val.kind === "cstr_byte_sub" || val.kind === "cstr_ptr_lt") return VAL_TOP;
  return val;
}

function cstrByteDependsOnReg(idxReg: string, targetReg: string): boolean {
  if (idxReg === targetReg) return true;
  if (idxReg.startsWith("__ptr__:")) {
    return idxReg.slice("__ptr__:".length) === targetReg;
  }
  return false;
}

function invalidateCstrBytesForIdx(state: WsState, idxReg: string): void {
  for (const [rk, rv] of state.regs) {
    if (
      (rv.kind === "cstr_byte" && cstrByteDependsOnReg(rv.idxReg, idxReg)) ||
      (rv.kind === "cstr_byte_sub" && rv.ptrReg === idxReg)
    ) {
      state.regs.set(rk, VAL_TOP);
    }
  }
  for (const [sk, sv] of state.stackVals) {
    if (
      (sv.kind === "cstr_byte" && cstrByteDependsOnReg(sv.idxReg, idxReg)) ||
      (sv.kind === "cstr_byte_sub" && sv.ptrReg === idxReg)
    ) {
      state.stackVals.set(sk, VAL_TOP);
    }
  }
}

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

type SafeSlice = {
  readonly lo: number;
  readonly hi: number;
  readonly initBytes: ReadonlySet<number>;
};

type WsState = {
  readonly regs: Map<string, AbsVal>;
  readonly stackVals: Map<number, AbsVal>;
  /** Protected saved slots (UNION at joins: no store may overwrite any slot saved on ANY path). */
  readonly savedSlots: Map<number, string>;
  /** Restorable saved slots (INTERSECTION at joins: pop/ldr restores callee-saved reg ONLY if intact on ALL paths). */
  readonly restorableSlots: Map<number, string>;
  /** Callee-saved registers guaranteed equal to their entry values (INTERSECTION at joins). */
  readonly preservedRegs: Set<string>;
  readonly liveAllocs: Map<number, number>;
  /** Borrowed non-protected stack slices from internal callers, keyed by slice ID (INTERSECTION at joins). */
  readonly callerStackSlices: Map<number, SafeSlice>;
  /** Definite initialized stack byte offsets relative to entry SP (INTERSECTION at joins, for strictReadSafety). */
  readonly initStackBytes: Set<number>;
  minArgc: number;
  cmpFact: CmpFact | null;
};

function cloneState(s: WsState): WsState {
  return {
    regs: new Map<string, AbsVal>(s.regs),
    stackVals: new Map<number, AbsVal>(s.stackVals),
    savedSlots: new Map<number, string>(s.savedSlots),
    restorableSlots: new Map<number, string>(s.restorableSlots),
    preservedRegs: new Set<string>(s.preservedRegs),
    liveAllocs: new Map<number, number>(s.liveAllocs),
    callerStackSlices: new Map<number, SafeSlice>(s.callerStackSlices),
    initStackBytes: new Set<number>(s.initStackBytes),
    minArgc: s.minArgc,
    cmpFact: s.cmpFact,
  };
}

function stateEquals(a: WsState, b: WsState): boolean {
  if (
    a.regs.size !== b.regs.size ||
    a.stackVals.size !== b.stackVals.size ||
    a.savedSlots.size !== b.savedSlots.size ||
    a.restorableSlots.size !== b.restorableSlots.size ||
    a.preservedRegs.size !== b.preservedRegs.size ||
    a.liveAllocs.size !== b.liveAllocs.size ||
    a.callerStackSlices.size !== b.callerStackSlices.size ||
    a.initStackBytes.size !== b.initStackBytes.size
  ) {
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
  for (const [k, v] of a.restorableSlots) {
    if (b.restorableSlots.get(k) !== v) return false;
  }
  for (const r of a.preservedRegs) {
    if (!b.preservedRegs.has(r)) return false;
  }
  for (const [k, v] of a.liveAllocs) {
    if (b.liveAllocs.get(k) !== v) return false;
  }
  for (const [k, v] of a.callerStackSlices) {
    const bv = b.callerStackSlices.get(k);
    if (bv === undefined || bv.lo !== v.lo || bv.hi !== v.hi || bv.initBytes.size !== v.initBytes.size) return false;
    for (const off of v.initBytes) {
      if (!bv.initBytes.has(off)) return false;
    }
  }
  for (const off of a.initStackBytes) {
    if (!b.initStackBytes.has(off)) return false;
  }
  if (a.minArgc !== b.minArgc) return false;
  return cmpFactEquals(a.cmpFact, b.cmpFact);
}

/** Returns true iff `sub` is subsumed by `sup` (`sub <= sup`), certifying a valid inductive post-fixpoint. */
function isSubState(sub: WsState, sup: WsState): boolean {
  for (const [k, sv] of sub.regs) {
    const pv = sup.regs.get(k) ?? VAL_TOP;
    if (!isSubVal(sv, pv)) return false;
  }
  for (const [k, pv] of sup.stackVals) {
    const sv = sub.stackVals.get(k);
    if (sv === undefined || !isSubVal(sv, pv)) return false;
  }
  for (const [k, v] of sub.savedSlots) {
    if (sup.savedSlots.get(k) !== v) return false;
  }
  for (const [k, v] of sup.restorableSlots) {
    if (sub.restorableSlots.get(k) !== v) return false;
  }
  for (const r of sup.preservedRegs) {
    if (!sub.preservedRegs.has(r)) return false;
  }
  for (const [id, pSize] of sup.liveAllocs) {
    const sSize = sub.liveAllocs.get(id);
    if (sSize === undefined || sSize < pSize) return false;
  }
  for (const [id, pSlice] of sup.callerStackSlices) {
    const sSlice = sub.callerStackSlices.get(id);
    if (sSlice === undefined || sSlice.lo > pSlice.lo || sSlice.hi < pSlice.hi) return false;
    for (const off of pSlice.initBytes) {
      if (!sSlice.initBytes.has(off)) return false;
    }
  }
  for (const off of sup.initStackBytes) {
    if (!sub.initStackBytes.has(off)) return false;
  }
  if (sub.minArgc < sup.minArgc) return false;
  if (sup.cmpFact !== null && !cmpFactEquals(sub.cmpFact, sup.cmpFact)) {
    return false;
  }
  return true;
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

  // Protected saved callee-saved slots: UNION keeps any slot protected on EITHER incoming path
  // so no store after a join can overwrite a slot that may hold a saved callee-saved register!
  const savedSlots = new Map<number, string>(prev.savedSlots);
  for (const [k, v] of incoming.savedSlots) {
    savedSlots.set(k, v);
  }

  // Restorable saved slots: INTERSECTION ensures pop/ldr restores a callee-saved register ONLY
  // if that exact slot held that exact register on ALL incoming paths!
  const restorableSlots = new Map<number, string>();
  for (const [k, v] of prev.restorableSlots) {
    if (incoming.restorableSlots.get(k) === v) {
      restorableSlots.set(k, v);
    }
  }

  // Preserved callee-saved registers: INTERSECTION across all incoming paths.
  const preservedRegs = new Set<string>();
  for (const r of prev.preservedRegs) {
    if (incoming.preservedRegs.has(r)) preservedRegs.add(r);
  }

  // Live allocations: INTERSECTION (an allocation is guaranteed live only if live on ALL paths!).
  const liveAllocs = new Map<number, number>();
  for (const [id, pSize] of prev.liveAllocs) {
    const iSize = incoming.liveAllocs.get(id);
    if (iSize !== undefined) {
      liveAllocs.set(id, Math.min(pSize, iSize));
    }
  }

  // Borrowed caller stack slices: INTERSECTION of safe ranges AND initialized bytes across all incoming paths.
  const callerStackSlices = new Map<number, SafeSlice>();
  for (const [id, ps] of prev.callerStackSlices) {
    const is = incoming.callerStackSlices.get(id);
    if (is !== undefined) {
      const lo = Math.max(ps.lo, is.lo);
      const hi = Math.min(ps.hi, is.hi);
      if (lo < hi) {
        const initBytes = new Set<number>();
        for (const off of ps.initBytes) {
          if (off >= lo && off < hi && is.initBytes.has(off)) initBytes.add(off);
        }
        callerStackSlices.set(id, { lo, hi, initBytes });
      }
    }
  }

  // Definite initialized stack bytes: INTERSECTION across all incoming paths.
  const initStackBytes = new Set<number>();
  for (const off of prev.initStackBytes) {
    if (incoming.initStackBytes.has(off)) initStackBytes.add(off);
  }

  const cmpFact = prev.cmpFact !== null && cmpFactEquals(prev.cmpFact, incoming.cmpFact) ? prev.cmpFact : null;
  const minArgc = Math.min(prev.minArgc, incoming.minArgc);

  return {
    regs,
    stackVals,
    savedSlots,
    restorableSlots,
    preservedRegs,
    liveAllocs,
    callerStackSlices,
    initStackBytes,
    minArgc,
    cmpFact,
  };
}

function getReg(state: WsState, isa: IsaId, reg: string, curDepth: number): AbsVal {
  const n = normReg(isa, reg);
  if (n === "rsp" || n === "sp") {
    return { kind: "ptr", region: "stack", lo: -curDepth, hi: -curDepth, allocId: -1 };
  }
  if (n === "xzr") return { kind: "const", value: 0 };
  return state.regs.get(n) ?? VAL_TOP;
}

/**
 * Applies AArch64 32-bit index extension (`SXTW` when `indexSigned32`, else `UXTW` for `wN`).
 * Only narrows when bounds are exact safe integers (`Number.isSafeInteger`); rounded IEEE-754
 * values (`>= 2^53`) fall back to the full 32-bit range so low-32-bit truncation never forges
 * a false constant (e.g. `(2^53 + 1) >>> 0` rounding to `0` instead of `1`).
 */
function extendArm64MemIndex(val: AbsVal, indexReg: string, indexSigned32: boolean): AbsVal {
  if (indexSigned32) {
    const b = valBounds(val);
    if (b === null || !Number.isSafeInteger(b.lo) || !Number.isSafeInteger(b.hi)) {
      return { kind: "interval", lo: -0x80000000, hi: 0x7fffffff };
    }
    if (b.lo === b.hi) {
      const mod32 = ((b.lo % 4294967296) + 4294967296) % 4294967296;
      const s = mod32 >= 0x80000000 ? mod32 - 0x100000000 : mod32;
      return { kind: "const", value: s };
    }
    if (b.lo >= -0x80000000 && b.hi <= 0x7fffffff) {
      return { kind: "interval", lo: b.lo, hi: b.hi };
    }
    if (b.lo >= 0x80000000 && b.hi <= 0xffffffff) {
      return { kind: "interval", lo: b.lo - 0x100000000, hi: b.hi - 0x100000000 };
    }
    return { kind: "interval", lo: -0x80000000, hi: 0x7fffffff };
  }
  if (indexReg.toLowerCase().startsWith("w")) {
    const b = valBounds(val);
    if (b === null || !Number.isSafeInteger(b.lo) || !Number.isSafeInteger(b.hi)) {
      return { kind: "interval", lo: 0, hi: 0xffffffff };
    }
    if (b.lo === b.hi) {
      const u = ((b.lo % 4294967296) + 4294967296) % 4294967296;
      return { kind: "const", value: u };
    }
    if (b.lo >= 0 && b.hi <= 0xffffffff) {
      return { kind: "interval", lo: b.lo, hi: b.hi };
    }
    if (b.lo >= -0x80000000 && b.hi < 0) {
      return { kind: "interval", lo: b.lo + 0x100000000, hi: b.hi + 0x100000000 };
    }
    return { kind: "interval", lo: 0, hi: 0xffffffff };
  }
  return val;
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
  indexSigned32: boolean = false,
): AbsVal {
  if (ripRelative) {
    return resolvePcRelRodata(CORE_BASE_VA + insnOffset + insnLength + disp, rodataBaseVa, rodataEndVa);
  }
  let acc: AbsVal = { kind: "const", value: disp };
  if (base !== null) {
    acc = addAbsVals(getReg(state, isa, base, curDepth), acc);
  }
  if (index !== null) {
    const rawIdxVal = getReg(state, isa, index, curDepth);
    const idxVal =
      isa === "aarch64" ? extendArm64MemIndex(rawIdxVal, index, indexSigned32) : rawIdxVal;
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
  callerStackSlices?: Map<number, SafeSlice>,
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

  if (addr.region === "caller_stack") {
    const slice = callerStackSlices?.get(addr.allocId);
    if (slice === undefined) {
      return { ok: false, reason: `borrowed caller stack slice id=${String(addr.allocId)} has no proved non-protected bounds` };
    }
    if (addr.lo < slice.lo || addr.hi + byteWidth > slice.hi) {
      return {
        ok: false,
        reason: `caller_stack(${String(addr.allocId)}) write [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds safe slice [${String(slice.lo)}, ${String(slice.hi)})`,
      };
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

type ReadCheckContext = {
  readonly contextBytes: number;
  readonly actualRodataBytes: number;
  readonly allowContextRead: boolean;
  readonly requireInitializedStack: boolean;
  readonly initStackBytes: Set<number>;
  readonly callerStackSlices: Map<number, SafeSlice>;
};

/**
 * Checks whether `[addr, addr + byteWidth)` is provably inside a readable region
 * (`stack` excluding return/callee-saved slots, `caller_stack`, `scratch`, `rodata`,
 * live `alloc(id)`, `context` when permitted, or NUL-bounded `argv_str`).
 */
function checkReadableRange(
  addr: AbsVal,
  byteWidth: number,
  lenVal: AbsVal | null,
  curDepth: number,
  savedSlots: Map<number, string>,
  liveAllocs: Map<number, number>,
  ctx?: ReadCheckContext,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const rodataLimit = ctx !== undefined ? ctx.actualRodataBytes : XPLAT_112K_LAYOUT.rodataBytes;
  const contextLimit = ctx !== undefined ? ctx.contextBytes : HOST_CONTEXT_LAYOUT.sizeBytes;
  if (addr.kind !== "ptr") {
    return { ok: false, reason: `read buffer is '${addr.kind}', not a proved readable region pointer` };
  }
  if (addr.region === "argv_str") {
    if (addr.lo !== 0 || addr.hi !== 0) {
      return { ok: false, reason: `argv string read must start at base offset 0 (got [${String(addr.lo)}, ${String(addr.hi)}])` };
    }
    if (lenVal !== null) {
      if (lenVal.kind === "const" && lenVal.value === 0) return { ok: true };
      if (addr.allocId >= 0 && (lenVal.kind === "cstr_bound" || lenVal.kind === "cstr_lt") && lenVal.strId === addr.allocId) {
        return { ok: true };
      }
    }
    return { ok: false, reason: "argv string read requires a proved NUL-terminated scan length matching the same argv string base" };
  }
  if (!Number.isFinite(byteWidth) || byteWidth < 0 || byteWidth > MAX_TRACKED_INT) {
    return { ok: false, reason: `unbounded or negative read width (${String(byteWidth)})` };
  }
  if (!Number.isFinite(addr.lo) || !Number.isFinite(addr.hi) || addr.lo > addr.hi) {
    return { ok: false, reason: `read offset interval [${String(addr.lo)}, ${String(addr.hi)}] in '${addr.region}' is unbounded` };
  }

  if (addr.region === "context") {
    if (ctx === undefined || !ctx.allowContextRead) {
      return { ok: false, reason: "region 'context' is not a host-readable buffer region" };
    }
    if (addr.lo < 0 || addr.hi + byteWidth > contextLimit) {
      return {
        ok: false,
        reason: `context read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds HostContext [0, ${String(contextLimit)})`,
      };
    }
    return { ok: true };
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
    if (ctx !== undefined && ctx.requireInitializedStack && byteWidth > 0) {
      for (let off = readLo; off < readHi; off++) {
        if (!ctx.initStackBytes.has(off)) {
          return {
            ok: false,
            reason: `stack read [${String(readLo)}, ${String(readHi)}) includes uninitialized stack byte at offset ${String(off)}`,
          };
        }
      }
    }
    return { ok: true };
  }

  if (addr.region === "caller_stack") {
    const slice = ctx?.callerStackSlices.get(addr.allocId);
    if (slice === undefined) {
      return { ok: false, reason: `borrowed caller stack slice id=${String(addr.allocId)} has no proved safe bounds` };
    }
    if (addr.lo < slice.lo || addr.hi + byteWidth > slice.hi) {
      return {
        ok: false,
        reason: `caller_stack(${String(addr.allocId)}) read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds safe slice [${String(slice.lo)}, ${String(slice.hi)})`,
      };
    }
    if (ctx?.requireInitializedStack === true) {
      for (let off = addr.lo; off < addr.hi + byteWidth; off++) {
        if (!slice.initBytes.has(off)) {
          return {
            ok: false,
            reason: `caller_stack(${String(addr.allocId)}) read byte at offset ${String(off)} is not proved initialized on all paths`,
          };
        }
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
    if (addr.lo < 0 || addr.hi + byteWidth > rodataLimit) {
      return {
        ok: false,
        reason: `rodata read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds mapped rodata region [0, ${String(rodataLimit)})`,
      };
    }
    return { ok: true };
  }

  if (addr.region === "alloc" || addr.region === "alloc_ro") {
    const allocSize = liveAllocs.get(addr.allocId);
    if (allocSize === undefined) {
      return { ok: false, reason: `read through freed or non-live allocation id=${String(addr.allocId)}` };
    }
    if (addr.lo < 0 || addr.hi + byteWidth > allocSize) {
      return {
        ok: false,
        reason: `${addr.region}(${String(addr.allocId)}) read [${String(addr.lo)}, ${String(addr.hi + byteWidth)}) exceeds proved allocation size [0, ${String(allocSize)})`,
      };
    }
    return { ok: true };
  }

  return { ok: false, reason: `region '${addr.region}' is not a readable buffer region` };
}

/**
 * Computes the maximal contiguous safe stack slice `[safeLo, safeHi)` containing `[ptrLo, ptrHi]`
 * strictly inside `[-curDepth, 0)` and disjoint from ALL `savedSlots`. Returns null if none exists.
 */
function computeSafeCallerStackSlice(
  ptrLo: number,
  ptrHi: number,
  curDepth: number,
  savedSlots: Map<number, string>,
  initStackBytes: ReadonlySet<number>,
): SafeSlice | null {
  if (!Number.isFinite(ptrLo) || !Number.isFinite(ptrHi) || ptrLo > ptrHi) return null;
  if (ptrLo < -curDepth || ptrHi >= 0) return null;
  let safeLo = -curDepth;
  let safeHi = 0;
  for (const [slotOff] of savedSlots) {
    const sLo = -slotOff;
    const sHi = -slotOff + 8;
    // If saved slot overlaps [ptrLo, ptrHi], no safe slice exists.
    if (ptrLo < sHi && sLo <= ptrHi) return null;
    if (sHi <= ptrLo) {
      if (sHi > safeLo) safeLo = sHi;
    } else if (sLo > ptrHi) {
      if (sLo < safeHi) safeHi = sLo;
    }
  }
  if (!(safeLo <= ptrLo && ptrHi < safeHi)) return null;
  const initBytes = new Set<number>();
  for (const off of initStackBytes) {
    if (off >= safeLo && off < safeHi) initBytes.add(off);
  }
  return { lo: safeLo, hi: safeHi, initBytes };
}

function resolveCatalogIntPrecondition(
  isa: IsaId,
  isaProfile: string,
  width: number,
  signed: boolean,
  min: number,
  max: IntLimit,
):
  | { readonly kind: "range"; readonly lo: number; readonly hi: number }
  | { readonly kind: "unconstrained_64" }
  | null {
  const prof = isa === "aarch64" ? arm64ProfileById(isaProfile) : profileById(isaProfile);
  if (prof === null) return null;
  if (width !== 8 && width !== 16 && width !== 32 && width !== 64) return null;
  if (min < 0 && !signed) return null;

  if (min >= 0) {
    // Match `src/catalog/verify.ts` exact entry-state assumptions:
    // Only wide unsigned 64-bit (`width === 64 && !signed && min === 0 && max === "profile.max_u64"`)
    // is verified as unbounded `"other"`; every other non-negative int param is bounded by
    // `min .. Math.min(limitValue(max, prof), widthCap)` where `widthCap <= MAX_TRACKED (0xffffffff)`.
    if (width === 64 && !signed && min === 0 && max === "profile.max_u64") {
      return { kind: "unconstrained_64" };
    }
    const declared = limitValue(max, prof);
    if (!Number.isFinite(declared) || declared < 0) return null;
    const widthCap =
      width === 8
        ? (signed ? 127 : 255)
        : width === 16
          ? (signed ? 32767 : 65535)
          : width === 32
            ? (signed ? 0x7fffffff : MAX_TRACKED)
            : MAX_TRACKED;
    const hi = Math.min(declared, widthCap);
    return min <= hi ? { kind: "range", lo: min, hi } : null;
  }

  // Signed parameter with min < 0.
  if (width === 64) {
    // Catalog binds signed 64-bit params with min < 0 as `"other"` ONLY when unbounded 64-bit;
    // any narrower declared [min, max] must still be proved at the call site.
    if (min <= -9223372036854775808 && max === "profile.max_u64") {
      return { kind: "unconstrained_64" };
    }
    const hi = max === "profile.max_u64" ? INF : limitValue(max, prof);
    if (Number.isNaN(hi) || min > hi) return null;
    return { kind: "range", lo: min, hi };
  }
  const widthLo = width === 8 ? -128 : width === 16 ? -32768 : -2147483648;
  const widthHi = width === 8 ? 127 : width === 16 ? 32767 : 2147483647;
  const declared = limitValue(max, prof);
  if (!Number.isFinite(declared)) return null;
  const lo = Math.max(min, widthLo);
  const hi = Math.min(declared, widthHi);
  return lo <= hi ? { kind: "range", lo, hi } : null;
}

function resolveProvedCatalogIntReturn(
  isa: IsaId,
  isaProfile: string,
  width: number,
  _signed: boolean,
  min: number,
  max: IntLimit,
): { readonly lo: number; readonly hi: number } | null {
  // Match `src/catalog/verify.ts:2896-2918`:
  // - If `ret.min < 0`, catalog skips ALL range verification -> return is UNPROVED (null -> VAL_TOP)!
  // - If `max === "profile.max_u64"` or `typeof max === "number" && max > MAX_TRACKED`,
  //   catalog has NO upper-bound proof above MAX_TRACKED regardless of `min` (e.g. min=0xffffffff
  //   must NEVER be clamped to a false constant [0xffffffff, 0xffffffff]) -> UNPROVED (null -> VAL_TOP)!
  if (min < 0) return null;
  if (max === "profile.max_u64") return null;
  if (typeof max === "number" && max > MAX_TRACKED) return null;
  const prof = isa === "aarch64" ? arm64ProfileById(isaProfile) : profileById(isaProfile);
  if (prof === null) return null;
  if (width !== 8 && width !== 16 && width !== 32 && width !== 64) return null;
  const declared = limitValue(max, prof);
  if (!Number.isFinite(declared) || declared > MAX_TRACKED) return null;
  const widthCap = width === 8 ? 255 : width === 16 ? 65535 : MAX_TRACKED;
  const hi = Math.min(declared, widthCap);
  if (!Number.isFinite(min) || !Number.isFinite(hi) || min > hi || hi > MAX_TRACKED) return null;
  return { lo: min, hi };
}

function isKnownGprName(isa: IsaId, name: string): boolean {
  const lc = name.toLowerCase();
  if (isa === "x86_64") {
    return (
      lc === "rax" || lc === "rbx" || lc === "rcx" || lc === "rdx" ||
      lc === "rsi" || lc === "rdi" || lc === "rbp" || lc === "rsp" ||
      lc === "r8" || lc === "r9" || lc === "r10" || lc === "r11" ||
      lc === "r12" || lc === "r13" || lc === "r14" || lc === "r15" ||
      lc === "eax" || lc === "ebx" || lc === "ecx" || lc === "edx" ||
      lc === "esi" || lc === "edi" || lc === "ebp" || lc === "esp"
    );
  }
  return /^([xw])([0-9]|[12][0-9]|30|zr)$/.test(lc) || lc === "sp" || lc === "lr" || lc === "fp";
}

function evalContractSpanExpr(
  expr: SpanExpr,
  state: WsState,
  isa: IsaId,
  curDepth: number,
  depth: number,
): { readonly lo: number; readonly hi: number } | null {
  if (depth > 8) return null;
  if (expr.op === "const") {
    if (!Number.isFinite(expr.value) || expr.value < 0 || expr.value > MAX_TRACKED_INT) return null;
    return { lo: expr.value, hi: expr.value };
  }
  if (expr.op === "param") {
    const b = valBounds(getReg(state, isa, expr.reg, curDepth));
    if (b === null || !Number.isFinite(b.lo) || !Number.isFinite(b.hi) || b.lo < 0 || b.hi > MAX_TRACKED_INT) {
      return null;
    }
    return b;
  }
  if (expr.op === "div_const") {
    if (expr.divisor < 1) return null;
    const a = evalContractSpanExpr(expr.a, state, isa, curDepth, depth + 1);
    if (a === null) return null;
    return { lo: Math.floor(a.lo / expr.divisor), hi: Math.floor(a.hi / expr.divisor) };
  }
  if (expr.op === "shr_const") {
    if (expr.shift < 0 || expr.shift > 52) return null;
    const a = evalContractSpanExpr(expr.a, state, isa, curDepth, depth + 1);
    if (a === null) return null;
    const div = Math.pow(2, expr.shift);
    return { lo: Math.floor(a.lo / div), hi: Math.floor(a.hi / div) };
  }
  if (expr.op === "align_up") {
    if (expr.align < 1 || (expr.align & (expr.align - 1)) !== 0) return null;
    const a = evalContractSpanExpr(expr.a, state, isa, curDepth, depth + 1);
    if (a === null) return null;
    const loShifted = a.lo + (expr.align - 1);
    const hiShifted = a.hi + (expr.align - 1);
    if (!Number.isSafeInteger(loShifted) || !Number.isSafeInteger(hiShifted)) return null;
    const lo = Math.floor(loShifted / expr.align) * expr.align;
    const hi = Math.floor(hiShifted / expr.align) * expr.align;
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || hi > MAX_TRACKED_INT) return null;
    return { lo, hi };
  }
  const a = evalContractSpanExpr(expr.a, state, isa, curDepth, depth + 1);
  const b = evalContractSpanExpr(expr.b, state, isa, curDepth, depth + 1);
  if (a === null || b === null) return null;
  if (expr.op === "min") {
    return { lo: Math.min(a.lo, b.lo), hi: Math.min(a.hi, b.hi) };
  }
  if (expr.op === "max") {
    return { lo: Math.max(a.lo, b.lo), hi: Math.max(a.hi, b.hi) };
  }
  if (expr.op === "add") {
    const lo = a.lo + b.lo;
    const hi = a.hi + b.hi;
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || hi > MAX_TRACKED_INT) return null;
    return { lo, hi };
  }
  if (expr.op === "sub") {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || lo < 0 || hi > MAX_TRACKED_INT) return null;
    return { lo, hi };
  }
  if (expr.op === "mul") {
    const lo = a.lo * b.lo;
    const hi = a.hi * b.hi;
    if (!Number.isFinite(lo) || !Number.isFinite(hi) || lo < 0 || hi > MAX_TRACKED_INT) return null;
    return { lo, hi };
  }
  return null;
}

function ptrRangesProvablyDisjoint(
  a: AbsVal,
  spanA: number,
  b: AbsVal,
  spanB: number,
): boolean {
  if (a.kind !== "ptr" || b.kind !== "ptr") return false;
  if (a.region !== b.region) return true;
  if ((a.region === "alloc" || a.region === "alloc_ro") && a.allocId !== b.allocId) return true;
  if (a.region === "caller_stack" && a.allocId !== b.allocId) return false;
  if (!Number.isFinite(a.lo) || !Number.isFinite(a.hi) || !Number.isFinite(b.lo) || !Number.isFinite(b.hi)) {
    return false;
  }
  return a.hi + spanA <= b.lo || b.hi + spanB <= a.lo;
}

/**
 * True iff `insn` performs a conditional memory store that may fail without writing to memory
 * (AArch64 exclusive stores `stxr*`/`stlxr*`/`stxp`/`stlxp`, AArch64 `cas*`/`casp*`, and x86-64
 * `cmpxchg*`). Such stores must never mark stack bytes as definitely initialized.
 */
export function isConditionalMemoryStore(insn: DecodedInsn): boolean {
  const op = insn.opName;
  return (
    op.startsWith("stxr") ||
    op.startsWith("stlxr") ||
    op === "stxp" ||
    op === "stlxp" ||
    op.startsWith("cas") ||
    op.startsWith("cmpxchg")
  );
}

function markInitializedStackBytes(initBytes: Set<number>, lo: number, width: number): void {
  if (!Number.isInteger(lo) || !Number.isInteger(width) || width <= 0 || width > 64) return;
  for (let i = 0; i < width; i++) {
    initBytes.add(lo + i);
  }
}

function markInitializedStackRange(initBytes: Set<number>, lo: number, len: number): void {
  if (!Number.isInteger(lo) || !Number.isInteger(len) || len <= 0 || len > 4096) return;
  for (let i = 0; i < len; i++) {
    initBytes.add(lo + i);
  }
}

/** Narrows an abstract value on a branch edge given a comparison `reg <op> rhsConst`. */
function refineOnBranch(state: WsState, cond: string | null, taken: boolean): WsState {
  if (state.cmpFact === null || cond === null) return state;
  const fact = state.cmpFact;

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

  // Refine `cmp qword [context + argcOffset], K` on >= / > / == branches (independent of register lookup).
  if (fact.cmpArgcConst !== null) {
    const k = fact.cmpArgcConst;
    if (k >= 0 && k <= MAX_TRACKED_INT) {
      let minVal = state.minArgc;
      if (eff === "ge" || eff === "ae" || eff === "hs" || eff === "e" || eff === "eq" || eff === "z") {
        minVal = Math.max(minVal, k);
      } else if (eff === "g" || eff === "gt" || eff === "a" || eff === "hi") {
        minVal = Math.max(minVal, k + 1);
      }
      if (minVal > state.minArgc) {
        const next = cloneState(state);
        next.minArgc = minVal;
        return next;
      }
    }
    return state;
  }

  const cur = state.regs.get(fact.reg);
  if (cur === undefined) return state;

  // Refine cursor-based C-string pointer with strictly separated branch-condition whitelists:
  // - `nul_test` (`cmp byte [ptr], 0`): ONLY `ne`/`nz` proves `byte != 0` (before terminator).
  // - `shifted_range` (`sub r, subImm; cmp r, imm` with `0 < subImm && subImm + imm <= 255`):
  //   ONLY unsigned `<=`/`<` (`be`/`ls`/`na`/`b`/`lo`/`c`/`nae`) proves `byte in [subImm, subImm+imm]`, hence `byte != 0`.
  if (fact.cstrPtrMode !== null) {
    if (cur.kind === "ptr" && cur.region === "argv_str" && cur.lo === 0 && cur.hi === 0 && cur.allocId === fact.cstrPtrStrId) {
      const condMatches =
        fact.cstrPtrMode === "nul_test"
          ? eff === "ne" || eff === "nz"
          : eff === "be" || eff === "ls" || eff === "na" || eff === "b" || eff === "lo" || eff === "c" || eff === "nae";
      if (condMatches) {
        const next = cloneState(state);
        next.regs.set(fact.reg, { kind: "cstr_ptr_lt", strId: fact.cstrPtrStrId });
        return next;
      }
    }
    return state;
  }

  // Refine 32-bit `sub r32, imm` + `jns`/`b.ge` when prior value was in [0, 0x7fffffff].
  if (fact.sub32NsHi !== null) {
    if (eff === "ns" || eff === "pl" || eff === "ge" || eff === "g" || eff === "gt") {
      const next = cloneState(state);
      next.regs.set(fact.reg, { kind: "interval", lo: 0, hi: fact.sub32NsHi });
      return next;
    }
    return state;
  }

  // Refine unsigned `< argc` / `< envc` branch into a proved `table_idx`.
  if (fact.rhsTableCount !== null) {
    if (
      !fact.isTestSelf &&
      (eff === "b" || eff === "lo" || eff === "c" || eff === "nae" || eff === "l" || eff === "lt" || eff === "nge")
    ) {
      const b = valBounds(cur);
      const isSigned = eff === "l" || eff === "lt" || eff === "nge";
      if (!isSigned || (b !== null && b.lo >= 0)) {
        const next = cloneState(state);
        next.regs.set(fact.reg, { kind: "table_idx", table: fact.rhsTableCount });
        return next;
      }
    }
    return state;
  }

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

  // Refine unchecked `alloc_result` into a live `Ptr("alloc" | "alloc_ro", 0, 0, id)` on non-negative (`>= 0`) branches.
  if (cur.kind === "alloc_result") {
    if (
      (fact.isTestSelf && (eff === "ns" || eff === "pl" || eff === "ge" || eff === "g" || eff === "gt")) ||
      (fact.rhsConst === 0 && (eff === "ge" || eff === "g" || eff === "gt" || eff === "ns" || eff === "pl"))
    ) {
      const next = cloneState(state);
      next.regs.set(fact.reg, {
        kind: "ptr",
        region: cur.readOnly === true ? "alloc_ro" : "alloc",
        lo: 0,
        hi: 0,
        allocId: cur.allocId,
      });
      return next;
    }
    return state;
  }

  // Refine `cmp reg(table_count("argv")), K` on >= / > / == branches.
  if (cur.kind === "table_count" && cur.table === "argv" && fact.rhsConst !== null) {
    const k = fact.rhsConst;
    if (k >= 0 && k <= MAX_TRACKED_INT) {
      let minVal = state.minArgc;
      if (eff === "ge" || eff === "ae" || eff === "hs" || eff === "e" || eff === "eq" || eff === "z") {
        minVal = Math.max(minVal, k);
      } else if (eff === "g" || eff === "gt" || eff === "a" || eff === "hi") {
        minVal = Math.max(minVal, k + 1);
      }
      if (minVal > state.minArgc) {
        const next = cloneState(state);
        next.minArgc = minVal;
        return next;
      }
    }
    return state;
  }

  // Refine `cmp reg, rhsReg` when `rhsReg` has a proved finite upper bound `rhsHiBound`.
  // Unsigned `<`/`<=` is sound ONLY when `rhs` is also proven non-negative (`fact.rhsNonNeg`),
  // because a negative signed RHS (e.g. failed `host_read` returning -1) wraps to >= 2^63 unsigned!
  if (fact.rhsConst === null && fact.rhsHiBound !== null) {
    const k = fact.rhsHiBound;
    if (!fact.isTestSelf && Number.isFinite(k) && k >= -MAX_TRACKED_INT && k <= MAX_TRACKED_INT) {
      const b = cur.kind === "top" ? { lo: NEG_INF, hi: INF } : valBounds(cur);
      if (b !== null) {
        let lo = b.lo;
        let hi = b.hi;
        if (eff === "b" || eff === "lo" || eff === "c" || eff === "nae") {
          if (!fact.rhsNonNeg || k < 0) return state;
          lo = Math.max(lo, 0);
          hi = Math.min(hi, k - 1);
        } else if (eff === "be" || eff === "ls" || eff === "na") {
          if (!fact.rhsNonNeg || k < 0) return state;
          lo = Math.max(lo, 0);
          hi = Math.min(hi, k);
        } else if (eff === "l" || eff === "lt" || eff === "nge") {
          hi = Math.min(hi, k - 1);
        } else if (eff === "le" || eff === "ng") {
          hi = Math.min(hi, k);
        } else {
          return state;
        }
        if (lo <= hi && !(lo === NEG_INF && hi === INF)) {
          const next = cloneState(state);
          next.regs.set(fact.reg, lo === hi ? { kind: "const", value: lo } : { kind: "interval", lo, hi });
          return next;
        }
      }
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
  } else if (eff === "ne" || eff === "nz") {
    if (lo === k) lo = k + 1;
    else if (hi === k) hi = k - 1;
    else return state;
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
    if ((v.kind === "ptr" && (v.region === "alloc" || v.region === "alloc_ro") && v.allocId === allocId) || (v.kind === "alloc_result" && v.allocId === allocId)) {
      state.regs.set(k, VAL_UNDEF);
    }
  }
  for (const [k, v] of state.stackVals) {
    if ((v.kind === "ptr" && (v.region === "alloc" || v.region === "alloc_ro") && v.allocId === allocId) || (v.kind === "alloc_result" && v.allocId === allocId)) {
      state.stackVals.set(k, VAL_UNDEF);
    }
  }
}

type WtoElement =
  | { readonly kind: "vertex"; readonly idx: number }
  | {
      readonly kind: "component";
      readonly head: number;
      readonly body: readonly WtoElement[];
      readonly sideEntries: readonly number[];
    };

function collectWtoVertices(elements: readonly WtoElement[], out: Set<number>): void {
  for (let i = 0; i < elements.length; i++) {
    const el = elements[i]!;
    if (el.kind === "vertex") {
      out.add(el.idx);
    } else {
      out.add(el.head);
      collectWtoVertices(el.body, out);
    }
  }
}

function attachComponentSideEntries(
  elements: readonly WtoElement[],
  predList: ReadonlyMap<number, readonly number[]>,
): WtoElement[] {
  const result: WtoElement[] = [];
  for (let i = 0; i < elements.length; i++) {
    const el = elements[i]!;
    if (el.kind === "vertex") {
      result.push(el);
    } else {
      const members = new Set<number>([el.head]);
      collectWtoVertices(el.body, members);
      const sideEntries: number[] = [];
      for (const v of members) {
        if (v === el.head) continue;
        const preds = predList.get(v);
        if (preds === undefined) continue;
        for (let pi = 0; pi < preds.length; pi++) {
          if (!members.has(preds[pi]!)) {
            sideEntries.push(v);
            break;
          }
        }
      }
      result.push({
        kind: "component",
        head: el.head,
        body: attachComponentSideEntries(el.body, predList),
        sideEntries,
      });
    }
  }
  return result;
}

/**
 * Iterative Bourdoncle (1993) Weak Topological Ordering (WTO) decomposition over a rooted CFG.
 * Acyclic subgraphs appear in topological order; every cycle is bracketed by an explicit
 * component head (`head`) so widening applies strictly at loop headers regardless of code layout.
 */
function computeBourdoncleWto(
  entryIdx: number,
  succMap: ReadonlyMap<number, readonly number[]>,
): readonly WtoElement[] {
  const INF_DFN = 0x7fff_ffff;
  const dfn = new Map<number, number>();
  const tarjanStack: number[] = [];
  let num = 0;

  type VisitFrame = {
    readonly kind: "visit";
    readonly v: number;
    readonly out: WtoElement[];
    head: number;
    loop: boolean;
    readonly succs: readonly number[];
    si: number;
  };
  type CompFrame = {
    readonly kind: "component";
    readonly v: number;
    readonly parentOut: WtoElement[];
    readonly body: WtoElement[];
    readonly succs: readonly number[];
    si: number;
  };
  type Frame = VisitFrame | CompFrame;

  const topOut: WtoElement[] = [];
  const frames: Frame[] = [];

  const pushVisit = (v: number, out: WtoElement[]): void => {
    tarjanStack.push(v);
    num += 1;
    dfn.set(v, num);
    frames.push({
      kind: "visit",
      v,
      out,
      head: num,
      loop: false,
      succs: succMap.get(v) ?? [],
      si: 0,
    });
  };

  pushVisit(entryIdx, topOut);

  while (frames.length > 0) {
    const top = frames[frames.length - 1]!;
    if (top.kind === "visit") {
      if (top.si < top.succs.length) {
        const s = top.succs[top.si]!;
        top.si += 1;
        const sDfn = dfn.get(s) ?? 0;
        if (sDfn === 0) {
          pushVisit(s, top.out);
        } else if (sDfn <= top.head) {
          top.head = sDfn;
          top.loop = true;
        }
      } else {
        frames.pop();
        const v = top.v;
        const retHead = top.head;
        const vDfn = dfn.get(v) ?? 0;
        const parent = frames.length > 0 ? frames[frames.length - 1]! : null;
        if (parent !== null && parent.kind === "visit" && retHead <= parent.head) {
          parent.head = retHead;
          parent.loop = true;
        }
        if (retHead === vDfn) {
          dfn.set(v, INF_DFN);
          let elem = tarjanStack.pop()!;
          if (top.loop) {
            while (elem !== v) {
              dfn.set(elem, 0);
              elem = tarjanStack.pop()!;
            }
            frames.push({
              kind: "component",
              v,
              parentOut: top.out,
              body: [],
              succs: top.succs,
              si: 0,
            });
          } else {
            top.out.push({ kind: "vertex", idx: v });
          }
        }
      }
    } else {
      if (top.si < top.succs.length) {
        const s = top.succs[top.si]!;
        top.si += 1;
        if ((dfn.get(s) ?? 0) === 0) {
          pushVisit(s, top.body);
        }
      } else {
        frames.pop();
        top.body.reverse();
        top.parentOut.push({ kind: "component", head: top.v, body: top.body, sideEntries: [] });
      }
    }
  }

  topOut.reverse();
  return topOut;
}

/**
 * Computes SCCs over the authored call graph in topological caller-before-callee order
 * (so each SCC's callers finish before the SCC runs, and non-trivial pure tail-call SCCs
 * can iterate their entry summaries to fixpoint).
 */
function computeCallGraphSccsTopDown(
  entries: readonly number[],
  edges: ReadonlyMap<number, ReadonlySet<number>>,
): readonly (readonly number[])[] {
  const entrySet = new Set<number>(entries);
  const idxMap = new Map<number, number>();
  const lowMap = new Map<number, number>();
  const onStack = new Set<number>();
  const stack: number[] = [];
  let nextIdx = 0;
  const revSccs: number[][] = [];

  for (let ei = 0; ei < entries.length; ei++) {
    const start = entries[ei]!;
    if (idxMap.has(start)) continue;
    type Frame = { readonly v: number; readonly outs: readonly number[]; pos: number };
    const getOuts = (v: number): number[] => {
      const s = edges.get(v);
      if (s === undefined) return [];
      const out: number[] = [];
      for (const t of s) {
        if (entrySet.has(t)) out.push(t);
      }
      return out;
    };
    idxMap.set(start, nextIdx);
    lowMap.set(start, nextIdx);
    nextIdx += 1;
    stack.push(start);
    onStack.add(start);
    const frames: Frame[] = [{ v: start, outs: getOuts(start), pos: 0 }];
    while (frames.length > 0) {
      const top = frames[frames.length - 1]!;
      if (top.pos < top.outs.length) {
        const w = top.outs[top.pos]!;
        top.pos += 1;
        if (!idxMap.has(w)) {
          idxMap.set(w, nextIdx);
          lowMap.set(w, nextIdx);
          nextIdx += 1;
          stack.push(w);
          onStack.add(w);
          frames.push({ v: w, outs: getOuts(w), pos: 0 });
        } else if (onStack.has(w)) {
          const cur = lowMap.get(top.v)!;
          const wi = idxMap.get(w)!;
          if (wi < cur) lowMap.set(top.v, wi);
        }
      } else {
        const v = top.v;
        frames.pop();
        const vLow = lowMap.get(v)!;
        if (frames.length > 0) {
          const p = frames[frames.length - 1]!.v;
          if (vLow < lowMap.get(p)!) lowMap.set(p, vLow);
        }
        if (vLow === idxMap.get(v)!) {
          const comp: number[] = [];
          while (stack.length > 0) {
            const w = stack.pop()!;
            onStack.delete(w);
            comp.push(w);
            if (w === v) break;
          }
          revSccs.push(comp);
        }
      }
    }
  }
  // Tarjan produces reverse topological order (callees first); reversing yields callers first.
  revSccs.reverse();
  return revSccs;
}

type FnFreeSummary =
  | { readonly kind: "none" }
  | { readonly kind: "only_params"; readonly paramRegs: readonly string[] }
  | { readonly kind: "any" };

/**
 * Computes exact per-function free summaries in bottom-up (callees before callers) order.
 * Classifies a function as `{ kind: "only_params", paramRegs }` ONLY when every reachable
 * `host_mem_free` call (direct or transitive) is proved to receive unmodified entry argument
 * register(s) and no other allocation can be freed; otherwise fails closed to `{ kind: "any" }`.
 */
function analyzeFnFreeSummaries(
  isa: IsaId,
  insns: readonly DecodedInsn[],
  indexByOffset: ReadonlyMap<number, number>,
  sccsTopDown: readonly (readonly number[])[],
  fnSuccMaps: ReadonlyMap<number, ReadonlyMap<number, readonly number[]>>,
  fnDepthMaps: ReadonlyMap<number, ReadonlyMap<number, number>>,
  fnMayFreeAlloc: ReadonlySet<number>,
  authoredEntrySet: ReadonlySet<number>,
  allowedSlotByIndex: ReadonlyMap<number, HostSlotSpec>,
  placedContracts: ReadonlyMap<number, RoutineContract> | undefined,
): Map<number, FnFreeSummary> {
  const summaries = new Map<number, FnFreeSummary>();
  const argRegs = isa === "x86_64" ? X64_ARG_REGS : ARM64_ARG_REGS;
  const callerSaved = isa === "x86_64" ? X64_CALLER_SAVED : ARM64_CALLER_SAVED;
  const calleeSavedList = isa === "x86_64" ? X64_CALLEE_SAVED : ARM64_CALLEE_SAVED;
  const spName = isa === "x86_64" ? "rsp" : "sp";

  type OriginState = {
    readonly regs: Map<string, string>;
    readonly stack: Map<number, string>;
  };

  const cloneOrigin = (s: OriginState): OriginState => ({
    regs: new Map<string, string>(s.regs),
    stack: new Map<number, string>(s.stack),
  });

  const intersectOrigin = (a: OriginState, b: OriginState): OriginState => {
    const regs = new Map<string, string>();
    for (const [k, v] of a.regs) {
      if (b.regs.get(k) === v) regs.set(k, v);
    }
    const stack = new Map<number, string>();
    for (const [k, v] of a.stack) {
      if (b.stack.get(k) === v) stack.set(k, v);
    }
    return { regs, stack };
  };

  const sameOrigin = (a: OriginState, b: OriginState): boolean => {
    if (a.regs.size !== b.regs.size || a.stack.size !== b.stack.size) return false;
    for (const [k, v] of a.regs) if (b.regs.get(k) !== v) return false;
    for (const [k, v] of a.stack) if (b.stack.get(k) !== v) return false;
    return true;
  };

  // Bottom-up: iterate SCCs from callees to callers.
  for (let si = sccsTopDown.length - 1; si >= 0; si--) {
    const comp = sccsTopDown[si]!;
    if (comp.length > 1) {
      // Any cyclic tail-call SCC that may free fails closed to `{ kind: "any" }`.
      for (let ci = 0; ci < comp.length; ci++) {
        const fnOff = comp[ci]!;
        summaries.set(fnOff, fnMayFreeAlloc.has(fnOff) ? { kind: "any" } : { kind: "none" });
      }
      continue;
    }
    const fnOff = comp[0]!;
    if (!fnMayFreeAlloc.has(fnOff)) {
      summaries.set(fnOff, { kind: "none" });
      continue;
    }

    const entryIdx = indexByOffset.get(fnOff)!;
    const succMap = fnSuccMaps.get(fnOff)!;
    const depthMap = fnDepthMaps.get(fnOff)!;

    const initRegs = new Map<string, string>();
    for (let ai = 0; ai < argRegs.length; ai++) {
      const r = argRegs[ai]!;
      initRegs.set(r, r);
    }
    const inStates = new Map<number, OriginState>();
    inStates.set(entryIdx, { regs: initRegs, stack: new Map<number, string>() });
    const wl: number[] = [entryIdx];
    const inQ = new Set<number>([entryIdx]);
    const freedParams = new Set<string>();
    let conservativeAny = false;
    let steps = 0;
    const maxSteps = Math.max(succMap.size * 16, 4096);

    for (let head = 0; head < wl.length; head++) {
      steps += 1;
      if (steps > maxSteps) {
        conservativeAny = true;
        break;
      }
      const idx = wl[head]!;
      inQ.delete(idx);
      const st = inStates.get(idx)!;
      const insn = insns[idx]!;
      const curDepth = depthMap.get(idx) ?? 0;
      const nextDepth = curDepth + computeStackDepthDelta(isa, insn);
      const next = cloneOrigin(st);

      const isTailToAuthored =
        insn.branchKind === "jmp" &&
        insn.branchTarget !== null &&
        authoredEntrySet.has(insn.branchTarget) &&
        insn.branchTarget !== fnOff;

      if (insn.branchKind === "call" || isTailToAuthored) {
        const target = insn.branchTarget as number;
        if (target < 0) {
          const slotIdx = slotIndexFromOffset(target);
          if (slotIdx === 5) {
            const orig = st.regs.get(argRegs[0]!);
            if (orig === undefined) {
              conservativeAny = true;
              break;
            }
            freedParams.add(orig);
          }
          const spec = allowedSlotByIndex.get(slotIdx);
          if (spec !== undefined && spec.args.some((a) => a.kind === "ptr_w")) {
            next.stack.clear();
          }
          for (let ci = 0; ci < callerSaved.length; ci++) next.regs.delete(callerSaved[ci]!);
        } else if (placedContracts !== undefined && placedContracts.has(target)) {
          const pc = placedContracts.get(target)!;
          next.stack.clear();
          for (let ci = 0; ci < callerSaved.length; ci++) next.regs.delete(callerSaved[ci]!);
          for (let ci = 0; ci < pc.abi.clobbers.length; ci++) next.regs.delete(normReg(isa, pc.abi.clobbers[ci]!));
          const presSet = new Set<string>(pc.abi.preserves.map((r) => normReg(isa, r)));
          for (let ci = 0; ci < calleeSavedList.length; ci++) {
            if (!presSet.has(calleeSavedList[ci]!)) next.regs.delete(calleeSavedList[ci]!);
          }
        } else {
          const calleeSum = summaries.get(target);
          if (calleeSum === undefined || calleeSum.kind === "any") {
            conservativeAny = true;
            break;
          }
          if (calleeSum.kind === "only_params") {
            for (let pi = 0; pi < calleeSum.paramRegs.length; pi++) {
              const orig = st.regs.get(calleeSum.paramRegs[pi]!);
              if (orig === undefined) {
                conservativeAny = true;
                break;
              }
              freedParams.add(orig);
            }
            if (conservativeAny) break;
          }
          if (!isTailToAuthored) {
            next.stack.clear();
            for (let ci = 0; ci < callerSaved.length; ci++) next.regs.delete(callerSaved[ci]!);
          }
        }
      } else {
        // Non-call instruction: preserve exact 64-bit register copies and direct SP spills/reloads.
        const op = insn.opName;
        const isX64PushReg =
          isa === "x86_64" &&
          insn.opClass === "push" &&
          insn.readsRegs.length === 1 &&
          insn.immediate === null &&
          !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
        const isX64PopReg =
          isa === "x86_64" &&
          insn.opClass === "pop" &&
          insn.writesRegs.length === 1 &&
          !insn.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite");

        if (isX64PushReg) {
          const src = normReg(isa, insn.readsRegs[0]!);
          const orig = st.regs.get(src);
          if (orig !== undefined) next.stack.set(nextDepth, orig);
          else next.stack.delete(nextDepth);
        } else if (isX64PopReg) {
          const dst = normReg(isa, insn.writesRegs[0]!);
          const orig = st.stack.get(curDepth);
          if (orig !== undefined) next.regs.set(dst, orig);
          else next.regs.delete(dst);
          next.stack.delete(curDepth);
        } else {
          // Handle memory writes conservatively for `next.stack`.
          if (insn.opClass === "string") {
            const sp = parseX64StringOp(insn);
            if (sp === null || sp.writesDst) next.stack.clear();
          }
          for (let mi = 0; mi < insn.memAccess.length; mi++) {
            const ma = insn.memAccess[mi]!;
            if (ma.kind !== "write" && ma.kind !== "readwrite") continue;
            if (ma.base === spName && ma.index === null && ma.width === 8 && (op === "mov" || op === "str") && insn.srcReg !== null) {
              const slotDepth = curDepth - ma.disp;
              const srcOrig = st.regs.get(normReg(isa, insn.srcReg));
              if (srcOrig !== undefined) next.stack.set(slotDepth, srcOrig);
              else next.stack.delete(slotDepth);
            } else {
              next.stack.clear();
            }
          }
          // Default: clear all written GPRs, then restore exact 64-bit reg-to-reg or direct SP reload.
          for (let wi = 0; wi < insn.writesRegs.length; wi++) {
            const w = normReg(isa, insn.writesRegs[wi]!);
            if (w !== spName && w !== "xzr") next.regs.delete(w);
          }
          const dst = insn.dstReg !== null ? normReg(isa, insn.dstReg) : null;
          if (dst !== null && dst !== spName && dst !== "xzr" && insn.opWidth === 64) {
            if (
              insn.memAccess.length === 0 &&
              (op === "mov" || (isa === "aarch64" && op === "orr" && insn.readsRegs.length === 2 && (insn.readsRegs[0] === "xzr" || insn.readsRegs[1] === "xzr")))
            ) {
              const srcRaw =
                op === "mov"
                  ? insn.srcReg
                  : insn.readsRegs[0] === "xzr"
                    ? insn.readsRegs[1]!
                    : insn.readsRegs[0]!;
              if (srcRaw !== null) {
                const orig = st.regs.get(normReg(isa, srcRaw));
                if (orig !== undefined) next.regs.set(dst, orig);
              }
            } else if (
              insn.memAccess.length === 1 &&
              insn.memAccess[0]!.kind === "read" &&
              insn.memAccess[0]!.base === spName &&
              insn.memAccess[0]!.index === null &&
              insn.memAccess[0]!.width === 8 &&
              (op === "mov" || op === "ldr")
            ) {
              const slotDepth = curDepth - insn.memAccess[0]!.disp;
              const orig = st.stack.get(slotDepth);
              if (orig !== undefined) next.regs.set(dst, orig);
            }
          }
        }
      }

      if (nextDepth < curDepth) {
        for (const sDepth of Array.from(next.stack.keys())) {
          if (sDepth > nextDepth) next.stack.delete(sDepth);
        }
      }

      const succs = succMap.get(idx) ?? [];
      for (let i = 0; i < succs.length; i++) {
        const sIdx = succs[i]!;
        const prev = inStates.get(sIdx);
        if (prev === undefined) {
          inStates.set(sIdx, cloneOrigin(next));
          if (!inQ.has(sIdx)) {
            wl.push(sIdx);
            inQ.add(sIdx);
          }
        } else {
          const merged = intersectOrigin(prev, next);
          if (!sameOrigin(merged, prev)) {
            inStates.set(sIdx, merged);
            if (!inQ.has(sIdx)) {
              wl.push(sIdx);
              inQ.add(sIdx);
            }
          }
        }
      }
    }

    if (conservativeAny || freedParams.size === 0) {
      summaries.set(fnOff, { kind: "any" });
    } else {
      summaries.set(fnOff, { kind: "only_params", paramRegs: Array.from(freedParams).sort() });
    }
  }

  return summaries;
}

/**
 * Sound fail-closed taint check proving a placed catalog routine NEVER reads from any address
 * derived from `paramReg` (for `access === "write"` parameters under `strictReadSafety`).
 * Returns `true` ONLY when no memory read (explicit or string op) can touch a `paramReg`-derived pointer.
 */
function isWriteOnlyParamNeverRead(
  isa: IsaId,
  sliceInsns: readonly DecodedInsn[],
  paramReg: string,
): boolean {
  const normParam = normReg(isa, paramReg);
  const spName = isa === "x86_64" ? "rsp" : "sp";
  const tainted = new Set<string>([normParam]);
  let stackTainted = false;

  // Monotone flow-insensitive fixpoint over the slice: over-approximates all reachable derivations
  // of `paramReg` (if even one path could derive a register from `paramReg` and read through it, returns false).
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < sliceInsns.length; i++) {
      const insn = sliceInsns[i]!;
      if (insn.opClass === "call" || insn.opClass === "call_indirect" || insn.opClass === "syscall") {
        return false;
      }
      if (insn.opClass === "string") {
        const sp = parseX64StringOp(insn);
        if (sp === null) return false;
        if (sp.readsSrc && tainted.has("rsi")) return false;
        if (sp.readsDst && tainted.has("rdi")) return false;
      }
      let readsTaintedMem = false;
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        const baseT = ma.base !== null && tainted.has(normReg(isa, ma.base));
        const idxT = ma.index !== null && tainted.has(normReg(isa, ma.index));
        if (ma.kind === "read" || ma.kind === "readwrite") {
          if (baseT || idxT) return false;
          if (stackTainted && ma.base !== null && normReg(isa, ma.base) === spName) {
            readsTaintedMem = true;
          }
        }
        if ((ma.kind === "write" || ma.kind === "readwrite") && !stackTainted) {
          for (let ri = 0; ri < insn.readsRegs.length; ri++) {
            const rn = normReg(isa, insn.readsRegs[ri]!);
            if (tainted.has(rn) && (ma.base === null || normReg(isa, ma.base) === spName)) {
              stackTainted = true;
              changed = true;
              break;
            }
          }
        }
      }
      let readsTaintedReg = readsTaintedMem;
      if (!readsTaintedReg) {
        for (let ri = 0; ri < insn.readsRegs.length; ri++) {
          if (tainted.has(normReg(isa, insn.readsRegs[ri]!))) {
            readsTaintedReg = true;
            break;
          }
        }
      }
      if (readsTaintedReg) {
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          const wn = normReg(isa, insn.writesRegs[wi]!);
          if (wn !== spName && wn !== "xzr" && !tainted.has(wn)) {
            tainted.add(wn);
            changed = true;
          }
        }
      }
    }
  }
  return true;
}

/**
 * Enforces natural operand-width alignment (2/4/8/16 B) on atomic memory accesses
 * (`insn.opClass === "atomic" || insn.lockPrefix === true`) to prevent architectural alignment
 * faults (AArch64 SIGBUS) and split-lock tearing.
 */
function checkAtomicNaturalAlign(
  isa: IsaId,
  ma: MemAccess,
  addr: AbsVal,
  width: number,
  state: WsState,
  curDepth: number,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (width <= 1) return { ok: true };
  if (addr.kind !== "ptr") {
    return { ok: false, reason: `atomic address is '${addr.kind}', alignment unproved for ${String(width)}-byte access` };
  }
  if (addr.region === "caller_stack" || addr.region === "argv_table" || addr.region === "argv_str") {
    return { ok: false, reason: `atomic ${String(width)}-byte access to '${addr.region}' has unproved natural alignment` };
  }
  // On x86-64 entry RSP is 8 mod 16; on AArch64 entry SP is 0 mod 16.
  // Scratch (64 KiB), rodata (4 KiB), alloc (16 B+), and context (16 B+) are all >= 16 B aligned.
  const maxGuaranteedAlign = addr.region === "stack" && isa === "x86_64" ? 16 : 16;
  if (width > maxGuaranteedAlign) {
    return { ok: false, reason: `atomic width ${String(width)} B exceeds proved region alignment` };
  }
  const phase = addr.region === "stack" && isa === "x86_64" ? 8 : 0;
  const isModZero = (v: number): boolean => Number.isSafeInteger(v) && (((v % width) + width) % width) === 0;

  if (addr.lo === addr.hi) {
    if (isModZero(addr.lo + phase)) return { ok: true };
    return {
      ok: false,
      reason: `atomic ${String(width)}-byte access at '${addr.region}' offset ${String(addr.lo)} is not ${String(width)}-byte aligned`,
    };
  }
  // Interval offset: prove base + disp + index*scale is aligned for every element in the interval.
  if (!ma.ripRelative && isModZero(ma.disp) && (ma.index === null || isModZero(ma.scale))) {
    if (ma.base === null) {
      if (isModZero(phase)) return { ok: true };
    } else {
      const bv = getReg(state, isa, ma.base, curDepth);
      if (bv.kind === "ptr" && bv.region === addr.region && bv.lo === bv.hi && isModZero(bv.lo + phase)) {
        return { ok: true };
      }
    }
  }
  return {
    ok: false,
    reason: `atomic ${String(width)}-byte access to '${addr.region}' interval [${String(addr.lo)}, ${String(addr.hi)}] is not proved ${String(width)}-byte aligned`,
  };
}

/** Converts an xplat `AbsVal` into an `X64StringPtrRegionBound` for `checkX64StringSpatialBounds`. */
function absValToStringRegionBound(
  val: AbsVal,
  curDepth: number,
  state: WsState,
  readCtx: ReadCheckContext,
): X64StringPtrRegionBound | null {
  if (val.kind !== "ptr") return null;
  if (!Number.isFinite(val.lo) || !Number.isFinite(val.hi) || val.lo > val.hi) return null;

  if (val.region === "scratch") {
    return {
      regionName: "scratch",
      live: true,
      nullable: false,
      readable: true,
      writable: true,
      offLo: val.lo,
      offHi: val.hi,
      regionLo: 0,
      regionEndLo: XPLAT_112K_LAYOUT.scratchBytes,
      regionEndHi: XPLAT_112K_LAYOUT.scratchBytes,
    };
  }
  if (val.region === "alloc" || val.region === "alloc_ro") {
    const allocSize = state.liveAllocs.get(val.allocId);
    return {
      regionName: `${val.region}(${String(val.allocId)})`,
      live: allocSize !== undefined,
      nullable: false,
      readable: true,
      writable: val.region === "alloc",
      offLo: val.lo,
      offHi: val.hi,
      regionLo: 0,
      regionEndLo: allocSize ?? 0,
      regionEndHi: allocSize ?? 0,
    };
  }
  if (val.region === "rodata") {
    return {
      regionName: "rodata",
      live: true,
      nullable: false,
      readable: true,
      writable: false,
      offLo: val.lo,
      offHi: val.hi,
      regionLo: 0,
      regionEndLo: readCtx.actualRodataBytes,
      regionEndHi: readCtx.actualRodataBytes,
    };
  }
  if (val.region === "context") {
    return {
      regionName: "context",
      live: true,
      nullable: false,
      readable: readCtx.allowContextRead,
      writable: false,
      offLo: val.lo,
      offHi: val.hi,
      regionLo: 0,
      regionEndLo: readCtx.contextBytes,
      regionEndHi: readCtx.contextBytes,
    };
  }
  if (val.region === "stack") {
    const excludedRanges: X64StringExcludedRange[] = [];
    for (const [slotOff, regName] of state.savedSlots) {
      excludedRanges.push({
        lo: -slotOff,
        hi: -slotOff + 8,
        label: `saved callee-saved '${regName}' slot`,
      });
    }
    return {
      regionName: "stack",
      live: true,
      nullable: false,
      readable: true,
      writable: true,
      offLo: val.lo,
      offHi: val.hi,
      regionLo: -curDepth,
      regionEndLo: 0,
      regionEndHi: 0,
      excludedRanges,
      checkInitializedRange: readCtx.requireInitializedStack
        ? (lo: number, hi: number): string | null => {
            for (let b = lo; b < hi; b++) {
              if (!readCtx.initStackBytes.has(b)) {
                return `stack read [${String(lo)}, ${String(hi)}) reads uninitialized stack byte at offset ${String(b)}`;
              }
            }
            return null;
          }
        : undefined,
    };
  }
  if (val.region === "caller_stack") {
    const slice = state.callerStackSlices.get(val.allocId);
    return {
      regionName: `caller_stack(${String(val.allocId)})`,
      live: slice !== undefined,
      nullable: false,
      readable: true,
      writable: true,
      offLo: val.lo,
      offHi: val.hi,
      regionLo: slice !== undefined ? slice.lo : 0,
      regionEndLo: slice !== undefined ? slice.hi : 0,
      regionEndHi: slice !== undefined ? slice.hi : 0,
      checkInitializedRange:
        readCtx.requireInitializedStack && slice !== undefined
          ? (lo: number, hi: number): string | null => {
              for (let b = lo; b < hi; b++) {
                if (!slice.initBytes.has(b)) {
                  return `caller_stack(${String(val.allocId)}) read [${String(lo)}, ${String(hi)}) reads uninitialized byte at offset ${String(b)}`;
                }
              }
              return null;
            }
          : undefined,
    };
  }
  return null;
}

/**
 * Runs Phase 2 `verifyCore` followed by Phase 3 whole-program write-safety verification.
 * Every store and every host-call output buffer (`ptr_w`) must be statically proved in
 * bounds inside `stack` (excluding return/callee-saved slots), `scratch`, or live `alloc(id)`.
 */
export function verifyWriteSafety(opts: VerifyWriteSafetyOptions): WriteSafetyResult {
  const isa = opts.isa;
  const strictReadSafety = opts.strictReadSafety === true;
  const spatialReadSafety = true;
  const isAppV1 = hasAppV1Profile(opts.activeProfiles);
  const resolvedLayout = opts.layout !== undefined ? resolvePortableLayout(opts.layout) : null;
  if (resolvedLayout !== null && !resolvedLayout.ok) {
    return fail(resolvedLayout.code, 0, resolvedLayout.message);
  }
  const contextBytes =
    opts.contextBytes ??
    (isAppV1
      ? HOST_APP_INFO_LAYOUT.baseOffset + HOST_APP_INFO_LAYOUT.sizeBytes
      : strictReadSafety
        ? HOST_CONTEXT_LAYOUT.sizeBytes
        : HOST_CONTEXT_EXTENSION_RESERVE_BYTES);
  const actualRodataBytes =
    opts.rodataLimitBytes ??
    opts.actualRodataBytes ??
    (resolvedLayout !== null
      ? resolvedLayout.rodataMaxBytes
      : isAppV1
        ? XPLAT_GUI_V1_LAYOUT.rodataMaxBytes
        : XPLAT_112K_LAYOUT.rodataBytes);
  if (
    !Number.isSafeInteger(contextBytes) ||
    contextBytes < 0 ||
    contextBytes > 4096 ||
    !Number.isSafeInteger(actualRodataBytes) ||
    actualRodataBytes < 0 ||
    actualRodataBytes > XPLAT_GUI_V1_LAYOUT.rodataMaxBytes
  ) {
    return fail(
      "core-invalid-memory-bounds",
      0,
      `invalid contextBytes (${String(contextBytes)}) or actualRodataBytes (${String(actualRodataBytes)})`,
    );
  }
  const rodataBaseVa =
    opts.rodataOffsetFromCore !== undefined
      ? CORE_BASE_VA + opts.rodataOffsetFromCore
      : resolvedLayout !== null
        ? CORE_BASE_VA + resolvedLayout.rodataOffsetFromCore
        : isAppV1
          ? CORE_BASE_VA + XPLAT_GUI_V1_LAYOUT.rodataOffsetFromCore
          : RODATA_BASE_VA;
  const rodataEndVa = rodataBaseVa + actualRodataBytes;
  const placedContracts = opts.placedContracts;
  const placedRanges: readonly PlacedCoreRange[] = opts.placedRanges ?? [];
  for (let pi = 0; pi < placedRanges.length; pi++) {
    const pr = placedRanges[pi]!;
    if (placedContracts === undefined || !placedContracts.has(pr.entryOffset)) {
      return fail(
        "core-missing-placed-contract",
        pr.entryOffset,
        `placed range at 0x${pr.entryOffset.toString(16)} is missing a verified RoutineContract in placedContracts`,
      );
    }
  }

  // Bound any supplied `rodataBytes` to `actualRodataBytes` so jump-table certification
  // never certifies reads beyond the mapped `.rodata` limit.
  const effectiveRodataBytes: readonly number[] | Uint8Array | undefined =
    opts.rodataBytes === undefined || opts.rodataBytes.length <= actualRodataBytes
      ? opts.rodataBytes
      : opts.rodataBytes instanceof Uint8Array
        ? opts.rodataBytes.subarray(0, actualRodataBytes)
        : opts.rodataBytes.slice(0, actualRodataBytes);

  // Always run Phase 2 core CFG, ABI, clobber, host-slot, and stack-ceiling verification first.
  // In non-leaf mode, defer non-SP store saved-slot invalidation to Phase 3 (which proves
  // per-store disjointness from savedSlots AND checks callee-saved preservation at every `ret`).
  const coreRes = verifyCore({
    isa: opts.isa,
    bytes: opts.bytes,
    allowedHostSlots: opts.allowedHostSlots,
    activeProfiles: opts.activeProfiles,
    entryMode: opts.entryMode,
    maxStackBytes: opts.maxStackBytes,
    requireStackProbe: opts.requireStackProbe,
    cpuLevel: opts.cpuLevel,
    layout: opts.layout,
    rodataBytes: effectiveRodataBytes,
    rodataOffsetFromCore: opts.rodataOffsetFromCore,
    deferCalleeSpillCheck: opts.entryMode !== "leaf",
    placedRanges: placedRanges.length > 0 ? placedRanges : undefined,
    nonStackPtrRegs: opts.nonStackPtrRegs,
    nonStackIntRegs: opts.nonStackIntRegs,
    provedNonStackStoreOffsets: opts.provedNonStackStoreOffsets,
  });
  if (!coreRes.ok) {
    return fail(coreRes.code, coreRes.offset, coreRes.message);
  }
  const certifiedJumpTargets = coreRes.certifiedJumpTargets;
  const certifiedJumpLoadOffsets = coreRes.certifiedJumpLoadOffsets;

  // Under `strictReadSafety`, prove which `access === "write"` parameters on placed catalog
  // routines are genuinely write-only (never read inside the slice) so callers may pass
  // uninitialized stack output buffers safely while dishonest write params still fail closed.
  const provedWriteOnlyParams = new Map<number, Set<string>>();
  if (strictReadSafety && placedContracts !== undefined && placedRanges.length > 0) {
    for (let pi = 0; pi < placedRanges.length; pi++) {
      const pr = placedRanges[pi]!;
      const pc = placedContracts.get(pr.entryOffset);
      if (pc === undefined) continue;
      let hasWriteParam = false;
      for (let ai = 0; ai < pc.abi.params.length; ai++) {
        const p = pc.abi.params[ai]!;
        if ((p.kind === "ptr" || p.kind === "struct_ptr") && p.access === "write") {
          hasWriteParam = true;
          break;
        }
      }
      if (!hasWriteParam) continue;
      const sliceBytes = opts.bytes.slice(pr.rangeStart, pr.rangeEnd);
      const decSlice =
        isa === "x86_64"
          ? decodeLeaf(sliceBytes, MAX_PORTABLE_PLACED_SLICE_INSNS)
          : decodeArm64Leaf(sliceBytes, MAX_PORTABLE_PLACED_SLICE_INSNS);
      if (!decSlice.ok) continue;
      const neverReadSet = new Set<string>();
      for (let ai = 0; ai < pc.abi.params.length; ai++) {
        const p = pc.abi.params[ai]!;
        if ((p.kind === "ptr" || p.kind === "struct_ptr") && p.access === "write") {
          if (isWriteOnlyParamNeverRead(isa, decSlice.insns, p.reg)) {
            neverReadSet.add(normReg(isa, p.reg));
          }
        }
      }
      provedWriteOnlyParams.set(pr.entryOffset, neverReadSet);
    }
  }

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

  // Decode authored segments (skipping placed catalog ranges, matching Phase 2 offsets exactly)
  // under the same fail-closed cumulative instruction budget enforced by `verifyCore`.
  const insns: DecodedInsn[] = [];
  if (placedRanges.length === 0) {
    const decoded =
      isa === "x86_64"
        ? decodeLeaf(opts.bytes, MAX_PORTABLE_CORE_INSNS)
        : decodeArm64Leaf(opts.bytes, MAX_PORTABLE_CORE_INSNS);
    if (!decoded.ok) return fail(decoded.code, decoded.offset, decoded.message);
    for (let i = 0; i < decoded.insns.length; i++) insns.push(decoded.insns[i]!);
  } else {
    const sortedPlaced = placedRanges.slice().sort((a, b) => a.rangeStart - b.rangeStart);
    let remainingInsns = MAX_PORTABLE_CORE_INSNS;
    let cursor = 0;
    for (let pi = 0; pi <= sortedPlaced.length; pi++) {
      const segEnd = pi < sortedPlaced.length ? sortedPlaced[pi]!.rangeStart : opts.bytes.length;
      if (segEnd > cursor) {
        if (remainingInsns <= 0) {
          return fail(
            "instruction-budget-exceeded",
            cursor,
            `authored core segments exceed ${String(MAX_PORTABLE_CORE_INSNS)}-instruction verification budget`,
          );
        }
        const slice = opts.bytes.slice(cursor, segEnd);
        const decoded =
          isa === "x86_64"
            ? decodeLeaf(slice, remainingInsns)
            : decodeArm64Leaf(slice, remainingInsns);
        if (!decoded.ok) return fail(decoded.code, cursor + decoded.offset, decoded.message);
        remainingInsns -= decoded.insns.length;
        for (let i = 0; i < decoded.insns.length; i++) {
          const di = decoded.insns[i]!;
          insns.push({
            ...di,
            offset: di.offset + cursor,
            branchTarget: di.branchTarget !== null ? di.branchTarget + cursor : null,
          });
        }
      }
      if (pi < sortedPlaced.length) cursor = sortedPlaced[pi]!.rangeEnd;
    }
  }
  const indexByOffset = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    if (insns[i]!.segPrefix !== undefined) {
      return fail(
        "write-safety-segment-prefix",
        insns[i]!.offset,
        `segment-prefixed instruction (${insns[i]!.segPrefix}:) is forbidden in portable core write-safety`,
      );
    }
    if (isa === "x86_64" && maySetDirectionFlagInsn(insns[i]!)) {
      return fail(
        "core-df-forbidden",
        insns[i]!.offset,
        `${insns[i]!.opName} at 0x${insns[i]!.offset.toString(16)} is forbidden; portable cores must preserve DF=0`,
      );
    }
    indexByOffset.set(insns[i]!.offset, i);
  }

  // Precompute per-function CFG, stack depths, internal call DAG, and host_mem_free reachability.
  const authoredEntrySet = new Set<number>(coreRes.functionEntries);
  const fnDepthMaps = new Map<number, Map<number, number>>();
  const fnSuccMaps = new Map<number, Map<number, number[]>>();
  const fnCallEdges = new Map<number, Set<number>>();
  const fnMayFreeAlloc = new Set<number>();

  for (let fi = 0; fi < coreRes.functionEntries.length; fi++) {
    const entryOff = coreRes.functionEntries[fi]!;
    const entryIdx = indexByOffset.get(entryOff)!;
    const depthAtEntry = new Map<number, number>();
    const succMap = new Map<number, number[]>();
    const callees = new Set<number>();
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
        if (target < 0) {
          const slotIdx = slotIndexFromOffset(target);
          if (slotIdx === 5) fnMayFreeAlloc.add(entryOff); // host_mem_free
          const spec = allowedSlotByIndex.get(slotIdx);
          if (spec === undefined || !spec.noreturn) {
            succs.push(cur.idx + 1);
          }
        } else {
          if (authoredEntrySet.has(target)) callees.add(target);
          succs.push(cur.idx + 1);
        }
      } else if (insn.branchKind === "jmp") {
        if (insn.branchTarget === null) {
          const jtTargets = certifiedJumpTargets?.get(insn.offset);
          if (jtTargets !== undefined) {
            for (let ti = 0; ti < jtTargets.length; ti++) {
              const tIdx = indexByOffset.get(jtTargets[ti]!);
              if (tIdx !== undefined && !succs.includes(tIdx)) succs.push(tIdx);
            }
          }
        } else {
          const target = insn.branchTarget;
          if (authoredEntrySet.has(target) && target !== entryOff) {
            // Direct tail call at depth === 0: terminates caller CFG and adds a call-graph edge.
            callees.add(target);
          } else {
            succs.push(indexByOffset.get(target)!);
          }
        }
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
    fnDepthMaps.set(entryOff, depthAtEntry);
    fnSuccMaps.set(entryOff, succMap);
    fnCallEdges.set(entryOff, callees);
  }

  // Propagate transitive `host_mem_free` reachability across the acyclic internal call graph.
  let freeChanged = true;
  while (freeChanged) {
    freeChanged = false;
    for (const [caller, callees] of fnCallEdges) {
      if (fnMayFreeAlloc.has(caller)) continue;
      for (const callee of callees) {
        if (fnMayFreeAlloc.has(callee)) {
          fnMayFreeAlloc.add(caller);
          freeChanged = true;
          break;
        }
      }
    }
  }

  const sccsTopDown = computeCallGraphSccsTopDown(coreRes.functionEntries, fnCallEdges);
  const fnFreeSummaries = analyzeFnFreeSummaries(
    isa,
    insns,
    indexByOffset,
    sccsTopDown,
    fnSuccMaps,
    fnDepthMaps,
    fnMayFreeAlloc,
    authoredEntrySet,
    allowedSlotByIndex,
    placedContracts,
  );
  const calleeSavedList = isa === "x86_64" ? X64_CALLEE_SAVED : ARM64_CALLEE_SAVED;

  // Joined entry states propagated from callers to internal helper functions.
  type HelperEntrySummary = {
    readonly argVals: Map<string, AbsVal>;
    readonly liveAllocs: Map<number, number>;
    readonly callerStackSlices: Map<number, SafeSlice>;
  };
  const helperEntrySummaries = new Map<number, HelperEntrySummary>();

  let totalStoresChecked = 0;
  let totalReadsChecked = 0;
  let totalHostBuffersChecked = 0;
  let totalContractCallsChecked = 0;
  let allHostOpenReadOnly = true;
  let nextAllocId = 1;
  let nextStrId = 1;
  let nextCallerSliceId = 1;

  const mergeHelperSummary = (
    target: number,
    callArgVals: Map<string, AbsVal>,
    callerLiveAllocs: Map<number, number>,
    callCallerSlices: Map<number, SafeSlice>,
    argRegs: readonly string[],
    widenSummary: boolean,
  ): boolean => {
    const prevSum = helperEntrySummaries.get(target);
    if (prevSum === undefined) {
      helperEntrySummaries.set(target, {
        argVals: new Map<string, AbsVal>(callArgVals),
        liveAllocs: new Map<number, number>(callerLiveAllocs),
        callerStackSlices: new Map<number, SafeSlice>(callCallerSlices),
      });
      return true;
    }
    let changed = false;
    for (let ai = 0; ai < argRegs.length; ai++) {
      const aReg = argRegs[ai]!;
      const pv = prevSum.argVals.get(aReg) ?? VAL_TOP;
      const nv = callArgVals.get(aReg) ?? VAL_TOP;
      const merged = widenSummary ? widenVal(pv, nv) : joinVal(pv, nv);
      if (!valEquals(merged, pv)) {
        prevSum.argVals.set(aReg, merged);
        changed = true;
      }
    }
    for (const [id, pSize] of Array.from(prevSum.liveAllocs.entries())) {
      const nSize = callerLiveAllocs.get(id);
      if (nSize === undefined) {
        prevSum.liveAllocs.delete(id);
        changed = true;
      } else if (nSize < pSize) {
        prevSum.liveAllocs.set(id, nSize);
        changed = true;
      }
    }
    for (const [id, pSl] of Array.from(prevSum.callerStackSlices.entries())) {
      const nSl = callCallerSlices.get(id);
      if (nSl === undefined) {
        prevSum.callerStackSlices.delete(id);
        changed = true;
      } else {
        const lo = Math.max(pSl.lo, nSl.lo);
        const hi = Math.min(pSl.hi, nSl.hi);
        if (lo < hi) {
          const initBytes = new Set<number>();
          for (const off of pSl.initBytes) {
            if (off >= lo && off < hi && nSl.initBytes.has(off)) initBytes.add(off);
          }
          if (lo !== pSl.lo || hi !== pSl.hi || initBytes.size !== pSl.initBytes.size) {
            prevSum.callerStackSlices.set(id, { lo, hi, initBytes });
            changed = true;
          }
        } else {
          prevSum.callerStackSlices.delete(id);
          changed = true;
        }
      }
    }
    return changed;
  };

  let sccSummaryChanged = false;

  const analyzeEntryFunction = (
    entryOff: number,
    propagateSummaries: boolean,
    runEnforcePass: boolean,
    widenSummaries: boolean,
  ): WriteSafetyFailure | null => {
    const entryIdx = indexByOffset.get(entryOff)!;
    const isMain = entryOff === 0;
    const depthAtEntry = fnDepthMaps.get(entryOff)!;
    const succMap = fnSuccMaps.get(entryOff)!;

    // Initial abstract state at function entry.
    const initRegs = new Map<string, AbsVal>();
    const initLiveAllocs = new Map<number, number>();
    const initCallerSlices = new Map<number, SafeSlice>();
    if (isMain) {
      if (helperEntrySummaries.has(0)) {
        return fail(
          "core-recursion-forbidden",
          0,
          "internal re-entry into core_main (0x0) is forbidden",
        );
      }
      initRegs.set(isa === "x86_64" ? "rdi" : "x0", {
        kind: "ptr",
        region: "context",
        lo: 0,
        hi: 0,
        allocId: -1,
      });
    } else {
      const summary = helperEntrySummaries.get(entryOff);
      if (summary !== undefined) {
        for (const [r, v] of summary.argVals) initRegs.set(r, v);
        for (const [id, sz] of summary.liveAllocs) initLiveAllocs.set(id, sz);
        for (const [id, sl] of summary.callerStackSlices) initCallerSlices.set(id, sl);
      }
    }
    const initState: WsState = {
      regs: initRegs,
      stackVals: new Map<number, AbsVal>(),
      savedSlots: new Map<number, string>(),
      restorableSlots: new Map<number, string>(),
      preservedRegs: new Set<string>(calleeSavedList),
      liveAllocs: initLiveAllocs,
      callerStackSlices: initCallerSlices,
      initStackBytes: new Set<number>(),
      minArgc: 0,
      cmpFact: null,
    };

    const inStates = new Map<number, WsState>();
    const nodeOutState = new Map<number, WsState>();
    const visitCounts = new Map<number, number>();
    const predList = new Map<number, number[]>();
    for (const [u, succs] of succMap) {
      for (let si = 0; si < succs.length; si++) {
        const sIdx = succs[si]!;
        let ps = predList.get(sIdx);
        if (ps === undefined) {
          ps = [];
          predList.set(sIdx, ps);
        }
        if (!ps.includes(u)) ps.push(u);
      }
    }
    const wto = attachComponentSideEntries(computeBourdoncleWto(entryIdx, succMap), predList);

    const allocIdByCallOffset = new Map<number, number>();
    const strIdByLoadOffset = new Map<number, number>();

    const stepInsn = (
      idx: number,
      state: WsState,
      enforceChecks: boolean,
      doPropagateSummary: boolean = false,
    ): { readonly next: WsState } | WriteSafetyFailure => {
      const insn = insns[idx]!;
      const curDepth = depthAtEntry.get(idx)!;
      const nextDepth = curDepth + computeStackDepthDelta(isa, insn);
      const next = cloneState(state);

      // Single post-step exit point: ANY SP increase (pop, post-index, pre-index, add sp/rsp)
      // drops every tracked stack/callee-saved/initialized slot below the new SP before returning.
      const finalizeStep = (out: WsState): { readonly next: WsState } => {
        if (nextDepth < curDepth) {
          for (const sOff of Array.from(out.savedSlots.keys())) {
            if (sOff > nextDepth) out.savedSlots.delete(sOff);
          }
          for (const sOff of Array.from(out.restorableSlots.keys())) {
            if (sOff > nextDepth) out.restorableSlots.delete(sOff);
          }
          for (const sOff of Array.from(out.stackVals.keys())) {
            if (sOff > nextDepth) out.stackVals.delete(sOff);
          }
          for (const bOff of Array.from(out.initStackBytes)) {
            if (bOff < -nextDepth) out.initStackBytes.delete(bOff);
          }
        }
        return { next: out };
      };

      const makeReadCtx = (allowContextRead: boolean, requireInitStack: boolean): ReadCheckContext => ({
        contextBytes,
        actualRodataBytes,
        allowContextRead,
        requireInitializedStack: requireInitStack,
        initStackBytes: state.initStackBytes,
        callerStackSlices: state.callerStackSlices,
      });

      // Verify deferred callee-saved preservation at every `ret` and direct tail call in non-leaf mode.
      const isDirectTailCall =
        insn.branchKind === "jmp" &&
        insn.branchTarget !== null &&
        authoredEntrySet.has(insn.branchTarget) &&
        insn.branchTarget !== entryOff;
      if (isRetInsn(insn) || isDirectTailCall) {
        if (enforceChecks && opts.entryMode !== "leaf") {
          for (let ci = 0; ci < calleeSavedList.length; ci++) {
            const cr = calleeSavedList[ci]!;
            if (!state.preservedRegs.has(cr)) {
              return fail(
                "core-callee-saved-clobbered",
                insn.offset,
                `${isDirectTailCall ? "tail call" : "ret"} at 0x${insn.offset.toString(16)} exits with callee-saved register '${cr}' not proved preserved`,
              );
            }
          }
        }
        if (isDirectTailCall && doPropagateSummary) {
          const target = insn.branchTarget as number;
          const argRegs = isa === "x86_64" ? X64_ARG_REGS : ARM64_ARG_REGS;
          const callArgVals = new Map<string, AbsVal>();
          const callCallerSlices = new Map<number, SafeSlice>();
          for (let ai = 0; ai < argRegs.length; ai++) {
            const aReg = argRegs[ai]!;
            const rawVal = getReg(state, isa, aReg, curDepth);
            if (rawVal.kind === "ptr" && rawVal.region === "caller_stack") {
              const sl = state.callerStackSlices.get(rawVal.allocId);
              if (sl !== undefined) {
                callCallerSlices.set(rawVal.allocId, sl);
                callArgVals.set(aReg, rawVal);
              } else {
                callArgVals.set(aReg, VAL_TOP);
              }
            } else if (rawVal.kind === "ptr" && rawVal.region === "stack") {
              // At depth === 0 caller has no active stack frame; fail closed to VAL_TOP.
              callArgVals.set(aReg, VAL_TOP);
            } else if (rawVal.kind === "cstr_byte") {
              callArgVals.set(aReg, { kind: "interval", lo: 0, hi: 255 });
            } else if (rawVal.kind === "cstr_byte_sub") {
              callArgVals.set(aReg, VAL_TOP);
            } else {
              callArgVals.set(aReg, rawVal);
            }
          }
          if (mergeHelperSummary(target, callArgVals, state.liveAllocs, callCallerSlices, argRegs, widenSummaries)) {
            sccSummaryChanged = true;
          }
        }
        return finalizeStep(next);
      }

      // Host call, placed catalog contract call, and internal helper call handling.
      if (insn.branchKind === "call") {
        const target = insn.branchTarget as number;
        const callerSaved = isa === "x86_64" ? X64_CALLER_SAVED : ARM64_CALLER_SAVED;
        const argRegs = isa === "x86_64" ? X64_ARG_REGS : ARM64_ARG_REGS;
        const retReg = isa === "x86_64" ? "rax" : "x0";
        if (isa === "aarch64") {
          next.preservedRegs.delete("x30");
        }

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
                  makeReadCtx(false, strictReadSafety),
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
              const chk = checkWritableRange(
                ptrVal,
                maxAccessBytes,
                curDepth,
                state.savedSlots,
                state.liveAllocs,
                state.callerStackSlices,
              );
              if (!chk.ok) {
                return fail(
                  "core-unproved-host-buffer",
                  insn.offset,
                  `host call '${spec.name}' output buffer '${argSpec.name}' at 0x${insn.offset.toString(16)} failed write safety: ${chk.reason}`,
                );
              }
            }

            // Every tracked stack slot AND saved return/callee-saved slot overlapping this host output buffer becomes untrusted.
            // Do NOT mark bytes initialized: host calls may fail or write partially, leaving destination bytes stale.
            if (ptrVal.kind === "ptr" && ptrVal.region === "stack") {
              invalidateOverlappingStackVals(next.stackVals, ptrVal.lo, ptrVal.hi + maxAccessBytes);
              invalidateOverlappingSavedSlots(next.savedSlots, ptrVal.lo, ptrVal.hi + maxAccessBytes);
              invalidateOverlappingSavedSlots(next.restorableSlots, ptrVal.lo, ptrVal.hi + maxAccessBytes);
            } else if (ptrVal.kind !== "ptr") {
              next.stackVals.clear();
              next.savedSlots.clear();
              next.restorableSlots.clear();
            }
          }

          // Handle `host_mem_alloc` (slot 4), `host_mmap_ro` (slot 51), `host_mem_free` (slot 5), and bounded byte-count returns.
          let hostRetVal: AbsVal = VAL_TOP;
          if (spec.allocEffect === "alloc" || spec.allocEffect === "alloc_ro") {
            const lenArgIdx = spec.allocEffect === "alloc_ro" ? 2 : 0;
            const lenVal = getReg(state, isa, argRegs[lenArgIdx]!, curDepth);
            const lb = valBounds(lenVal);
            if (lb !== null && lb.lo > 0 && Number.isFinite(lb.lo)) {
              let id = allocIdByCallOffset.get(insn.offset);
              if (id === undefined) {
                id = nextAllocId;
                nextAllocId += 1;
                allocIdByCallOffset.set(insn.offset, id);
              }
              next.liveAllocs.set(id, lb.lo);
              hostRetVal = {
                kind: "alloc_result",
                allocId: id,
                minSize: lb.lo,
                ...(spec.allocEffect === "alloc_ro" ? { readOnly: true } : {}),
              };
            }
          } else if (spec.allocEffect === "free") {
            const ptrVal = getReg(state, isa, argRegs[0]!, curDepth);
            const freeLenVal = getReg(state, isa, argRegs[1]!, curDepth);
            const freeLenBounds = valBounds(freeLenVal);
            const allocSize =
              ptrVal.kind === "ptr" &&
              (ptrVal.region === "alloc" || ptrVal.region === "alloc_ro") &&
              ptrVal.lo === 0 &&
              ptrVal.hi === 0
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

          if (enforceChecks && spec.index === 12) {
            // Track whether every reachable `host_open` call passes a constant read-only flags word.
            const flagsVal = getReg(state, isa, argRegs[2]!, curDepth);
            const flagsConst =
              flagsVal.kind === "const"
                ? flagsVal.value
                : flagsVal.kind === "interval" && flagsVal.lo === flagsVal.hi
                  ? flagsVal.lo
                  : null;
            if (flagsConst === null || !isReadOnlyHostOpenFlags(flagsConst)) {
              allHostOpenReadOnly = false;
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

        // Placed catalog routine call: O(1) contract verification against `zerolang-contract-v2` `abi.params[]`!
        const placedContract = placedContracts?.get(target);
        if (placedContract !== undefined) {
          if (enforceChecks) {
            // Finding #1: Reject any contract whose parameter names shadow register names (or another param's reg).
            const declaredParamRegs = new Set<string>();
            for (let pi = 0; pi < placedContract.abi.params.length; pi++) {
              declaredParamRegs.add(normReg(isa, placedContract.abi.params[pi]!.reg));
            }
            for (let pi = 0; pi < placedContract.abi.params.length; pi++) {
              const pCheck = placedContract.abi.params[pi]!;
              const pNormReg = normReg(isa, pCheck.reg);
              if (pNormReg === "rsp" || pNormReg === "sp") {
                return fail(
                  "core-unproved-contract-call",
                  insn.offset,
                  `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: parameter '${pCheck.name}' uses forbidden stack register '${pCheck.reg}'`,
                );
              }
              const pNameNorm = normReg(isa, pCheck.name);
              if (
                (isKnownGprName(isa, pCheck.name) && pNameNorm !== pNormReg) ||
                (declaredParamRegs.has(pNameNorm) && pNameNorm !== pNormReg)
              ) {
                return fail(
                  "core-unproved-contract-call",
                  insn.offset,
                  `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: parameter name '${pCheck.name}' on '${pCheck.reg}' shadows another register name`,
                );
              }
            }
            for (let ri = 0; ri < placedContract.abi.returns.length; ri++) {
              const rCheck = placedContract.abi.returns[ri]!;
              const rNormReg = normReg(isa, rCheck.reg);
              if (rNormReg === "rsp" || rNormReg === "sp") {
                return fail(
                  "core-unproved-contract-call",
                  insn.offset,
                  `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: return '${rCheck.name}' uses forbidden stack register '${rCheck.reg}'`,
                );
              }
            }
          }
          const checkedPtrs = new Map<string, { readonly ptr: AbsVal; readonly spanHi: number; readonly access: "read" | "write" | "readwrite" }>();
          for (let pi = 0; pi < placedContract.abi.params.length; pi++) {
            const param = placedContract.abi.params[pi]!;
            if (param.kind === "f32" || param.kind === "f64" || param.kind === "vec4f") continue;
            const normP = normReg(isa, param.reg);
            const argVal = getReg(state, isa, normP, curDepth);
            if (param.kind === "int") {
              if (enforceChecks) {
                const req = resolveCatalogIntPrecondition(
                  isa,
                  placedContract.isa_profile,
                  param.width,
                  param.signed,
                  param.min,
                  param.max,
                );
                if (req === null) {
                  return fail(
                    "core-unproved-contract-call",
                    insn.offset,
                    `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: int param '${param.name}' (${param.reg}) has unresolvable profile/width bounds`,
                  );
                }
                if (argVal.kind === "ptr" || argVal.kind === "alloc_result" || argVal.kind === "undef") {
                  return fail(
                    "core-unproved-contract-call",
                    insn.offset,
                    `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: int param '${param.name}' (${param.reg}) received non-integer '${argVal.kind}'`,
                  );
                }
                if (req.kind === "range") {
                  const ab = valBounds(argVal);
                  if (ab === null) {
                    return fail(
                      "core-unproved-contract-call",
                      insn.offset,
                      `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: int param '${param.name}' (${param.reg}, width=${String(param.width)}) has unproved bounds for [${String(req.lo)}, ${String(req.hi)}]`,
                    );
                  }
                  if (ab.lo < req.lo || ab.hi > req.hi) {
                    return fail(
                      "core-unproved-contract-call",
                      insn.offset,
                      `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: int param '${param.name}' [${String(ab.lo)}, ${String(ab.hi)}] violates [${String(req.lo)}, ${String(req.hi)}] (width=${String(param.width)})`,
                    );
                  }
                }
              }
              continue;
            }
            if (param.kind !== "ptr" && (param.kind !== "struct_ptr" || !isPureScalarStructParam(param))) {
              if (enforceChecks) {
                return fail(
                  "core-unproved-contract-call",
                  insn.offset,
                  `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: unsupported param kind '${param.kind}' on '${param.name}' (arena_v1 / non-scalar descriptors require proved embedded pointers)`,
                );
              }
              continue;
            }
            // Pointer parameter (`ptr` or pure-scalar `struct_ptr`).
            const spanBounds = evalContractSpanExpr(param.span_bytes, state, isa, curDepth, 0);
            if (enforceChecks) {
              if (spanBounds === null) {
                return fail(
                  "core-unproved-contract-call",
                  insn.offset,
                  `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: ptr param '${param.name}' span_bytes is unproved or overflows tracked range`,
                );
              }
              const spanHi = spanBounds.hi;
              // Check alignment when `param.align > 1` (argv_str and borrowed caller_stack have unknown base alignment;
              // x86-64 entry RSP is 8 mod 16 due to pushed return address; AArch64 entry SP is 16-byte aligned; page-aligned regions up to 4096).
              if (param.align > 1) {
                const isPow2 = Number.isInteger(param.align) && (param.align & (param.align - 1)) === 0;
                const maxRegionAlign =
                  argVal.kind === "ptr"
                    ? (argVal.region === "argv_str" || argVal.region === "caller_stack"
                        ? 1
                        : argVal.region === "stack"
                          ? 16
                          : 4096)
                    : 0;
                const effOff =
                  argVal.kind === "ptr" && argVal.region === "stack" && isa === "x86_64"
                    ? argVal.lo + 8
                    : argVal.kind === "ptr"
                      ? argVal.lo
                      : NaN;
                const aligned =
                  isPow2 &&
                  argVal.kind === "ptr" &&
                  param.align <= maxRegionAlign &&
                  argVal.lo === argVal.hi &&
                  Number.isInteger(effOff) &&
                  ((effOff % param.align) === 0);
                if (!aligned) {
                  return fail(
                    "core-unproved-contract-call",
                    insn.offset,
                    `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: ptr param '${param.name}' not proved ${String(param.align)}-byte aligned`,
                  );
                }
              }
              if (param.access === "read") {
                const chk = checkReadableRange(
                  argVal,
                  spanHi,
                  null,
                  curDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  makeReadCtx(false, strictReadSafety),
                );
                if (!chk.ok) {
                  return fail(
                    "core-unproved-contract-call",
                    insn.offset,
                    `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: read param '${param.name}' failed: ${chk.reason}`,
                  );
                }
              } else {
                const chk = checkWritableRange(
                  argVal,
                  spanHi,
                  curDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  state.callerStackSlices,
                );
                if (!chk.ok) {
                  return fail(
                    "core-unproved-contract-call",
                    insn.offset,
                    `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: ${param.access} param '${param.name}' failed: ${chk.reason}`,
                  );
                }
                const writeParamNeverRead =
                  param.access === "write" &&
                  (provedWriteOnlyParams.get(target)?.has(normP) === true);
                if (
                  strictReadSafety &&
                  (param.access === "readwrite" || (param.access === "write" && !writeParamNeverRead))
                ) {
                  const rChk = checkReadableRange(
                    argVal,
                    spanHi,
                    null,
                    curDepth,
                    state.savedSlots,
                    state.liveAllocs,
                    makeReadCtx(false, true),
                  );
                  if (!rChk.ok) {
                    return fail(
                      "core-unproved-contract-call",
                      insn.offset,
                      `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: ${param.access} param '${param.name}' failed strict init/read safety: ${rChk.reason}`,
                    );
                  }
                }
              }
              checkedPtrs.set(normP, { ptr: argVal, spanHi, access: param.access });
            }
            if (param.access === "write" || param.access === "readwrite") {
              const spanHi = spanBounds !== null ? spanBounds.hi : INF;
              if (argVal.kind === "ptr" && argVal.region === "stack") {
                // Do NOT mark writable catalog spans initialized: routines may return early or write partially.
                invalidateOverlappingStackVals(next.stackVals, argVal.lo, argVal.hi + spanHi);
                invalidateOverlappingSavedSlots(next.savedSlots, argVal.lo, argVal.hi + spanHi);
                invalidateOverlappingSavedSlots(next.restorableSlots, argVal.lo, argVal.hi + spanHi);
              } else if (argVal.kind !== "ptr") {
                next.stackVals.clear();
                next.savedSlots.clear();
                next.restorableSlots.clear();
              }
            }
          }

          if (enforceChecks) {
            // Check every declared `memory.disjoint_pairs` pair at caller site!
            for (let di = 0; di < placedContract.memory.disjoint_pairs.length; di++) {
              const pair = placedContract.memory.disjoint_pairs[di]!;
              const rA = normReg(isa, pair[0]!);
              const rB = normReg(isa, pair[1]!);
              const pA = checkedPtrs.get(rA);
              const pB = checkedPtrs.get(rB);
              if (pA === undefined || pB === undefined || !ptrRangesProvablyDisjoint(pA.ptr, pA.spanHi, pB.ptr, pB.spanHi)) {
                return fail(
                  "core-unproved-contract-call",
                  insn.offset,
                  `call to '${placedContract.id}@${placedContract.version}' at 0x${insn.offset.toString(16)}: disjoint_pair (${pair[0]}, ${pair[1]}) is not proved non-overlapping`,
                );
              }
            }
            totalContractCallsChecked += 1;
          }

          // Apply contract postconditions: clobber caller-saved regs, every explicitly clobbered reg,
          // and any callee-saved reg not listed in `abi.preserves`, then set declared returns.
          const preservedByCallee = new Set<string>();
          for (let pri = 0; pri < placedContract.abi.preserves.length; pri++) {
            preservedByCallee.add(normReg(isa, placedContract.abi.preserves[pri]!));
          }
          for (let ci = 0; ci < callerSaved.length; ci++) {
            const cReg = callerSaved[ci]!;
            next.regs.set(cReg, VAL_UNDEF);
            invalidateCstrBytesForIdx(next, cReg);
          }
          for (let ci = 0; ci < placedContract.abi.clobbers.length; ci++) {
            const cReg = normReg(isa, placedContract.abi.clobbers[ci]!);
            next.regs.set(cReg, VAL_UNDEF);
            next.preservedRegs.delete(cReg);
            invalidateCstrBytesForIdx(next, cReg);
          }
          for (let ci = 0; ci < calleeSavedList.length; ci++) {
            const csReg = calleeSavedList[ci]!;
            if (!preservedByCallee.has(csReg)) {
              next.regs.set(csReg, VAL_UNDEF);
              next.preservedRegs.delete(csReg);
              invalidateCstrBytesForIdx(next, csReg);
            }
          }
          next.regs.set(retReg, VAL_TOP);
          for (let ri = 0; ri < placedContract.abi.returns.length; ri++) {
            const retSpec = placedContract.abi.returns[ri]!;
            const rNorm = normReg(isa, retSpec.reg);
            next.preservedRegs.delete(rNorm);
            if (retSpec.kind === "int") {
              const retBounds = resolveProvedCatalogIntReturn(
                isa,
                placedContract.isa_profile,
                retSpec.width,
                retSpec.signed,
                retSpec.min,
                retSpec.max,
              );
              if (retBounds !== null) {
                next.regs.set(
                  rNorm,
                  retBounds.lo === retBounds.hi
                    ? { kind: "const", value: retBounds.lo }
                    : { kind: "interval", lo: clampLo(retBounds.lo), hi: clampHi(retBounds.hi) },
                );
              } else {
                next.regs.set(rNorm, VAL_TOP);
              }
            } else if (retSpec.kind === "ptr_alias") {
              const aliasedParam = placedContract.abi.params.find(
                (p) => p.kind === "ptr" && normReg(isa, p.reg) === normReg(isa, retSpec.same_as_param),
              );
              if (aliasedParam !== undefined) {
                next.regs.set(rNorm, getReg(state, isa, normReg(isa, aliasedParam.reg), curDepth));
              } else {
                next.regs.set(rNorm, VAL_TOP);
              }
            }
          }
          next.cmpFact = null;
          return finalizeStep(next);
        }

        // Authored internal helper call: propagate joined argument states on enforce pass (DAG callers run before callees!).
        let passedCallerStackPtr = false;
        const callArgVals = new Map<string, AbsVal>();
        const callCallerSlices = new Map<number, SafeSlice>();
        for (let ai = 0; ai < argRegs.length; ai++) {
          const aReg = argRegs[ai]!;
          const rawVal = getReg(state, isa, aReg, curDepth);
          if (rawVal.kind === "ptr" && rawVal.region === "stack") {
            passedCallerStackPtr = true;
            const safeSlice = computeSafeCallerStackSlice(rawVal.lo, rawVal.hi, curDepth, state.savedSlots, state.initStackBytes);
            if (safeSlice !== null) {
              const sliceId = nextCallerSliceId;
              nextCallerSliceId += 1;
              callCallerSlices.set(sliceId, safeSlice);
              callArgVals.set(aReg, { kind: "ptr", region: "caller_stack", lo: rawVal.lo, hi: rawVal.hi, allocId: sliceId });
            } else {
              callArgVals.set(aReg, VAL_TOP);
            }
          } else if (rawVal.kind === "ptr" && rawVal.region === "caller_stack") {
            const sl = state.callerStackSlices.get(rawVal.allocId);
            if (sl !== undefined) {
              callCallerSlices.set(rawVal.allocId, sl);
              callArgVals.set(aReg, rawVal);
            } else {
              callArgVals.set(aReg, VAL_TOP);
            }
          } else if (rawVal.kind === "cstr_byte") {
            callArgVals.set(aReg, { kind: "interval", lo: 0, hi: 255 });
          } else if (rawVal.kind === "cstr_byte_sub") {
            callArgVals.set(aReg, VAL_TOP);
          } else {
            callArgVals.set(aReg, rawVal);
          }
        }
        if (doPropagateSummary && authoredEntrySet.has(target)) {
          if (mergeHelperSummary(target, callArgVals, state.liveAllocs, callCallerSlices, argRegs, widenSummaries)) {
            sccSummaryChanged = true;
          }
        }
        if (passedCallerStackPtr) {
          // Callee may overwrite caller's non-protected stack slice; drop tracked caller stackVals conservatively.
          next.stackVals.clear();
        }
        if (fnMayFreeAlloc.has(target)) {
          const freeSum = fnFreeSummaries.get(target);
          let scrubbedPrecisely = false;
          if (freeSum !== undefined && freeSum.kind === "only_params") {
            const exactIdsToScrub: number[] = [];
            let allExact = true;
            for (let pi = 0; pi < freeSum.paramRegs.length; pi++) {
              const pReg = freeSum.paramRegs[pi]!;
              const argVal = getReg(state, isa, pReg, curDepth);
              if (
                argVal.kind === "ptr" &&
                (argVal.region === "alloc" || argVal.region === "alloc_ro") &&
                argVal.lo === 0 &&
                argVal.hi === 0 &&
                argVal.allocId >= 0 &&
                next.liveAllocs.has(argVal.allocId)
              ) {
                exactIdsToScrub.push(argVal.allocId);
              } else {
                allExact = false;
                break;
              }
            }
            if (allExact) {
              for (let si = 0; si < exactIdsToScrub.length; si++) {
                scrubFreedAlloc(next, exactIdsToScrub[si]!);
              }
              scrubbedPrecisely = true;
            }
          }
          if (!scrubbedPrecisely) {
            for (const allocId of Array.from(next.liveAllocs.keys())) {
              scrubFreedAlloc(next, allocId);
            }
          }
        }
        for (let ci = 0; ci < callerSaved.length; ci++) {
          const cReg = callerSaved[ci]!;
          next.regs.set(cReg, VAL_UNDEF);
          invalidateCstrBytesForIdx(next, cReg);
        }
        next.regs.set(retReg, VAL_TOP);
        next.cmpFact = null;
        return finalizeStep(next);
      }

      // Shared x86-64 string-instruction (`rep movs`/`stos`/`lods`/`scas`/`cmps`) spatial-bounds proof.
      if (insn.opClass === "string") {
        const spec = isa === "x86_64" ? parseX64StringOp(insn) : null;
        if (spec === null) {
          if (enforceChecks) {
            totalStoresChecked += 1;
            return fail(
              "core-unproved-store",
              insn.offset,
              `string instruction '${insn.opName}' at 0x${insn.offset.toString(16)} is not a supported x86-64 string form`,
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

        const strReadCtx = makeReadCtx(true, strictReadSafety);
        const rcxVal = getReg(state, isa, "rcx", curDepth);
        const rcxBounds = spec.usesRcx ? valBounds(rcxVal) : { lo: 1, hi: 1 };
        const countBound =
          rcxBounds !== null && Number.isFinite(rcxBounds.lo) && Number.isFinite(rcxBounds.hi)
            ? { lo: rcxBounds.lo, hi: rcxBounds.hi }
            : null;
        const rsiVal = getReg(state, isa, "rsi", curDepth);
        const rdiVal = getReg(state, isa, "rdi", curDepth);
        const srcBound = spec.readsSrc ? absValToStringRegionBound(rsiVal, curDepth, state, strReadCtx) : null;
        const dstBound =
          spec.readsDst || spec.writesDst
            ? absValToStringRegionBound(rdiVal, curDepth, state, strReadCtx)
            : null;

        // Phase 2 (`verifyCore`) already enforces `maySetDirectionFlagInsn(insn)` refusal across the
        // entire core, so DF=0 is statically invariant on every path reaching this instruction.
        const strRes = checkX64StringSpatialBounds({
          spec,
          dfGuaranteedZero: true,
          count: countBound,
          src: srcBound !== null ? [srcBound] : null,
          dst: dstBound !== null ? [dstBound] : null,
        });

        if (enforceChecks) {
          if (spec.writesDst) totalStoresChecked += 1;
          if (spec.readsSrc || spec.readsDst) totalReadsChecked += 1;
          if (!strRes.ok) {
            const failCode =
              strRes.code === "uninitialized-read"
                ? "core-uninitialized-read"
                : spec.writesDst
                  ? "core-unproved-store"
                  : "core-unproved-read";
            return fail(
              failCode,
              insn.offset,
              `string instruction '${insn.opName}' at 0x${insn.offset.toString(16)} failed spatial bounds (${strRes.code}): ${strRes.reason}`,
            );
          }
        }

        const dropCmpFactForReg = (reg: string): void => {
          if (next.cmpFact !== null && next.cmpFact.reg === reg) {
            next.cmpFact = null;
          }
        };

        if (strRes.ok) {
          const post = strRes.post;
          if (post.rcx.kind === "interval") {
            next.regs.set(
              "rcx",
              post.rcx.lo === post.rcx.hi
                ? { kind: "const", value: post.rcx.lo }
                : { kind: "interval", lo: clampLo(post.rcx.lo), hi: clampHi(post.rcx.hi) },
            );
            invalidateCstrBytesForIdx(next, "rcx");
            dropCmpFactForReg("rcx");
          } else if (post.rcx.kind === "top") {
            next.regs.set("rcx", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rcx");
            dropCmpFactForReg("rcx");
          }
          if (post.srcDelta.kind === "interval") {
            const deltaVal: AbsVal =
              post.srcDelta.lo === post.srcDelta.hi
                ? { kind: "const", value: post.srcDelta.lo }
                : { kind: "interval", lo: clampLo(post.srcDelta.lo), hi: clampHi(post.srcDelta.hi) };
            next.regs.set("rsi", addAbsVals(rsiVal, deltaVal));
            invalidateCstrBytesForIdx(next, "rsi");
            dropCmpFactForReg("rsi");
          } else if (post.srcDelta.kind === "top") {
            next.regs.set("rsi", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rsi");
            dropCmpFactForReg("rsi");
          }
          if (post.dstDelta.kind === "interval") {
            const deltaVal: AbsVal =
              post.dstDelta.lo === post.dstDelta.hi
                ? { kind: "const", value: post.dstDelta.lo }
                : { kind: "interval", lo: clampLo(post.dstDelta.lo), hi: clampHi(post.dstDelta.hi) };
            next.regs.set("rdi", addAbsVals(rdiVal, deltaVal));
            invalidateCstrBytesForIdx(next, "rdi");
            dropCmpFactForReg("rdi");
          } else if (post.dstDelta.kind === "top") {
            next.regs.set("rdi", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rdi");
            dropCmpFactForReg("rdi");
          }
          if (post.rax === "u32") {
            next.regs.set("rax", { kind: "interval", lo: 0, hi: 0xffff_ffff });
            invalidateCstrBytesForIdx(next, "rax");
            dropCmpFactForReg("rax");
          } else if (post.rax === "top") {
            next.regs.set("rax", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rax");
            dropCmpFactForReg("rax");
          }
          for (let ai = 0; ai < strRes.accesses.length; ai++) {
            const acc = strRes.accesses[ai]!;
            if (acc.role === "dst-write" && rdiVal.kind === "ptr" && rdiVal.region === "stack") {
              invalidateOverlappingStackVals(next.stackVals, acc.accessLo, acc.accessHi);
              invalidateOverlappingSavedSlots(next.savedSlots, acc.accessLo, acc.accessHi);
              invalidateOverlappingSavedSlots(next.restorableSlots, acc.accessLo, acc.accessHi);
              if (acc.guaranteedHi > acc.guaranteedLo) {
                markInitializedStackRange(next.initStackBytes, acc.guaranteedLo, acc.guaranteedHi - acc.guaranteedLo);
              }
            }
          }
        } else {
          // Non-enforce pass before loop bounds stabilize: havoc written regs and stack values conservatively.
          if (spec.writesDst) next.stackVals.clear();
          if (spec.usesRcx) {
            next.regs.set("rcx", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rcx");
            dropCmpFactForReg("rcx");
          }
          if (spec.readsSrc) {
            next.regs.set("rsi", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rsi");
            dropCmpFactForReg("rsi");
          }
          if (spec.readsDst || spec.writesDst) {
            next.regs.set("rdi", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rdi");
            dropCmpFactForReg("rdi");
          }
          if (spec.writesRax) {
            next.regs.set("rax", VAL_TOP);
            invalidateCstrBytesForIdx(next, "rax");
            dropCmpFactForReg("rax");
          }
        }
        // Any register written by the string instruction invalidates any comparison fact mentioning it,
        // even when the instruction does not modify architectural flags (e.g., `lods`/`movs`/`stos`).
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          dropCmpFactForReg(normReg(isa, insn.writesRegs[wi]!));
        }
        if (spec.clobbersFlags) {
          next.cmpFact = null;
        }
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
        markInitializedStackBytes(next.initStackBytes, -nextDepth, 8);
        const pushed = normalizeX64Reg(insn.readsRegs[0]!);
        if (isCalleeSaved("x86_64", pushed) && state.preservedRegs.has(pushed)) {
          next.savedSlots.set(nextDepth, pushed);
          next.restorableSlots.set(nextDepth, pushed);
        } else {
          next.stackVals.set(nextDepth, degradeForStackSpill(getReg(state, isa, pushed, curDepth)));
        }
        return finalizeStep(next);
      }
      if (isX64Push) {
        // Memory `push [reg]` / `push [rsp]` or immediate `push imm`: pushes a loaded/immediate value,
        // NEVER saves a callee-saved register or copies `reg`'s pointer provenance.
        if (spatialReadSafety && enforceChecks) {
          for (let m = 0; m < insn.memAccess.length; m++) {
            const ma = insn.memAccess[m]!;
            if (ma.kind === "read" || ma.kind === "readwrite") {
              totalReadsChecked += 1;
              const rAddr = evalMemAddr(isa, ma.base, ma.index, ma.scale, ma.disp, ma.ripRelative, state, curDepth, insn.offset, insn.length, rodataBaseVa, rodataEndVa, ma.indexSigned32 === true);
              const rChk = checkReadableRange(rAddr, ma.width, null, curDepth, state.savedSlots, state.liveAllocs, makeReadCtx(true, strictReadSafety));
              if (!rChk.ok) {
                return fail(
                  rChk.reason.includes("uninitialized") ? "core-uninitialized-read" : "core-unproved-read",
                  insn.offset,
                  `read '${insn.opName}' at 0x${insn.offset.toString(16)} failed read safety: ${rChk.reason}`,
                );
              }
            }
          }
        }
        invalidateOverlappingStackVals(next.stackVals, -nextDepth, -nextDepth + 8);
        invalidateOverlappingSavedSlots(next.savedSlots, -nextDepth, -nextDepth + 8);
        invalidateOverlappingSavedSlots(next.restorableSlots, -nextDepth, -nextDepth + 8);
        markInitializedStackBytes(next.initStackBytes, -nextDepth, 8);
        if (insn.immediate !== null && !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite")) {
          next.stackVals.set(nextDepth, { kind: "const", value: insn.immediate });
        }
        return finalizeStep(next);
      }
      // Strict read check for EVERY x86-64 POP form (register POP AND memory POP):
      // POP always reads 8 bytes from [rsp, rsp + 8) = [-curDepth, -curDepth + 8) BEFORE incrementing RSP.
      if (isX64Pop && spatialReadSafety && enforceChecks) {
        totalReadsChecked += 1;
        if (curDepth < 8) {
          return fail(
            "core-unproved-read",
            insn.offset,
            `pop at 0x${insn.offset.toString(16)} reads [${String(-curDepth)}, ${String(-curDepth + 8)}) outside allocated stack frame`,
          );
        }
        const popRestoringCallee =
          isRegPop &&
          state.restorableSlots.get(curDepth) === normalizeX64Reg(insn.writesRegs[0]!);
        if (!popRestoringCallee) {
          const pChk = checkReadableRange(
            { kind: "ptr", region: "stack", lo: -curDepth, hi: -curDepth, allocId: -1 },
            8,
            null,
            curDepth,
            state.savedSlots,
            state.liveAllocs,
            makeReadCtx(false, strictReadSafety),
          );
          if (!pChk.ok) {
            return fail(
              "core-unproved-read",
              insn.offset,
              `pop source [rsp, rsp+8) at 0x${insn.offset.toString(16)} failed strict read safety: ${pChk.reason}`,
            );
          }
        } else {
          for (let off = -curDepth; off < -curDepth + 8; off++) {
            if (!state.initStackBytes.has(off)) {
              return fail(
                "core-unproved-read",
                insn.offset,
                `pop source byte at stack offset ${String(off)} at 0x${insn.offset.toString(16)} is not proved initialized`,
              );
            }
          }
        }
      }
      if (isRegPop) {
        const popped = normalizeX64Reg(insn.writesRegs[0]!);
        const restored = state.restorableSlots.get(curDepth);
        next.savedSlots.delete(curDepth);
        next.restorableSlots.delete(curDepth);
        if (restored !== undefined && restored === popped) {
          next.preservedRegs.add(popped);
        } else if (isCalleeSaved("x86_64", popped)) {
          next.preservedRegs.delete(popped);
        }
        const reloaded = state.stackVals.get(curDepth);
        next.stackVals.delete(curDepth);
        if (next.cmpFact !== null && next.cmpFact.reg === popped) next.cmpFact = null;
        invalidateCstrBytesForIdx(next, popped);
        next.regs.set(popped, reloaded ?? VAL_TOP);
        return finalizeStep(next);
      }
      const isArm64SpLdpLdr =
        isa === "aarch64" &&
        (insn.opName === "ldp" || insn.opName === "ldr") &&
        insn.memAccess.length >= 1 &&
        insn.memAccess.every((m) => m.kind === "read" && m.base === "sp" && m.index === null);
      if (isArm64SpLdpLdr && insn.opWidth >= 64) {
        const ma = insn.memAccess[0]!;
        const off0 = curDepth - ma.disp;
        const readBytes = insn.opName === "ldp" ? ma.width * 2 : ma.width;
        const activeDepth = insn.writeback === "pre" ? nextDepth : curDepth;
        const strictlyInFrame = off0 <= activeDepth && off0 - readBytes >= 0;
        if (strictlyInFrame && insn.opName === "ldp" && insn.writesRegs.length >= 2) {
          const r0 = normalizeArm64Reg(insn.writesRegs[0]!);
          const r1 = normalizeArm64Reg(insn.writesRegs[1]!);
          const restores0 = isCalleeSaved("aarch64", r0) && state.restorableSlots.get(off0) === r0;
          const restores1 = isCalleeSaved("aarch64", r1) && state.restorableSlots.get(off0 - ma.width) === r1;
          if (restores0 || restores1) {
            if (strictReadSafety && enforceChecks) {
              totalReadsChecked += 2;
              for (let off = -off0; off < -off0 + readBytes; off++) {
                if (!state.initStackBytes.has(off)) {
                  return fail(
                    "core-uninitialized-read",
                    insn.offset,
                    `ldp restore at 0x${insn.offset.toString(16)} reads uninitialized stack byte at offset ${String(off)}`,
                  );
                }
              }
              if (!restores0) {
                const chk0 = checkReadableRange(
                  { kind: "ptr", region: "stack", lo: -off0, hi: -off0, allocId: -1 },
                  ma.width,
                  null,
                  activeDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  makeReadCtx(false, true),
                );
                if (!chk0.ok) {
                  return fail(
                    chk0.reason.includes("uninitialized") ? "core-uninitialized-read" : "core-unproved-read",
                    insn.offset,
                    `ldp at 0x${insn.offset.toString(16)} lane 0 failed strict read safety: ${chk0.reason}`,
                  );
                }
              }
              if (!restores1) {
                const chk1 = checkReadableRange(
                  { kind: "ptr", region: "stack", lo: -(off0 - ma.width), hi: -(off0 - ma.width), allocId: -1 },
                  ma.width,
                  null,
                  activeDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  makeReadCtx(false, true),
                );
                if (!chk1.ok) {
                  return fail(
                    chk1.reason.includes("uninitialized") ? "core-uninitialized-read" : "core-unproved-read",
                    insn.offset,
                    `ldp at 0x${insn.offset.toString(16)} lane 1 failed strict read safety: ${chk1.reason}`,
                  );
                }
              }
            }
            if (restores0) next.preservedRegs.add(r0);
            else if (isCalleeSaved("aarch64", r0)) next.preservedRegs.delete(r0);
            if (restores1) next.preservedRegs.add(r1);
            else if (isCalleeSaved("aarch64", r1)) next.preservedRegs.delete(r1);
            if (r0 !== "xzr") {
              next.regs.set(r0, VAL_TOP);
              invalidateCstrBytesForIdx(next, r0);
            }
            if (r1 !== "xzr") {
              next.regs.set(r1, VAL_TOP);
              invalidateCstrBytesForIdx(next, r1);
            }
            if (next.cmpFact !== null && (next.cmpFact.reg === r0 || next.cmpFact.reg === r1)) next.cmpFact = null;
            return finalizeStep(next);
          }
        } else if (strictlyInFrame && insn.opName === "ldr" && insn.writesRegs.length >= 1) {
          const r0 = normalizeArm64Reg(insn.writesRegs[0]!);
          if (isCalleeSaved("aarch64", r0) && state.restorableSlots.get(off0) === r0) {
            if (strictReadSafety && enforceChecks) {
              totalReadsChecked += 1;
              for (let off = -off0; off < -off0 + readBytes; off++) {
                if (!state.initStackBytes.has(off)) {
                  return fail(
                    "core-uninitialized-read",
                    insn.offset,
                    `ldr restore at 0x${insn.offset.toString(16)} reads uninitialized stack byte at offset ${String(off)}`,
                  );
                }
              }
            }
            next.preservedRegs.add(r0);
            next.regs.set(r0, VAL_TOP);
            invalidateCstrBytesForIdx(next, r0);
            if (next.cmpFact !== null && next.cmpFact.reg === r0) next.cmpFact = null;
            return finalizeStep(next);
          }
        }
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
          const cs0 = isCalleeSaved("aarch64", r0);
          const cs1 = isCalleeSaved("aarch64", r1);
          if (cs0 || cs1) {
            if (enforceChecks) {
              if (!cs0) {
                const wChk0 = checkWritableRange(
                  { kind: "ptr", region: "stack", lo: -off0, hi: -off0, allocId: -1 },
                  ma.width,
                  activeDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  state.callerStackSlices,
                );
                if (!wChk0.ok) {
                  return fail(
                    "core-unproved-store",
                    insn.offset,
                    `stp at 0x${insn.offset.toString(16)} lane 0 failed write safety: ${wChk0.reason}`,
                  );
                }
              }
              if (!cs1) {
                const wChk1 = checkWritableRange(
                  { kind: "ptr", region: "stack", lo: -(off0 - ma.width), hi: -(off0 - ma.width), allocId: -1 },
                  ma.width,
                  activeDepth,
                  state.savedSlots,
                  state.liveAllocs,
                  state.callerStackSlices,
                );
                if (!wChk1.ok) {
                  return fail(
                    "core-unproved-store",
                    insn.offset,
                    `stp at 0x${insn.offset.toString(16)} lane 1 failed write safety: ${wChk1.reason}`,
                  );
                }
              }
            }
            invalidateOverlappingStackVals(next.stackVals, -off0, -off0 + storeBytes);
            invalidateOverlappingSavedSlots(next.savedSlots, -off0, -off0 + storeBytes);
            invalidateOverlappingSavedSlots(next.restorableSlots, -off0, -off0 + storeBytes);
            markInitializedStackBytes(next.initStackBytes, -off0, storeBytes);
            if (cs0 && state.preservedRegs.has(r0)) {
              next.savedSlots.set(off0, r0);
              next.restorableSlots.set(off0, r0);
            }
            if (cs1 && state.preservedRegs.has(r1)) {
              next.savedSlots.set(off0 - ma.width, r1);
              next.restorableSlots.set(off0 - ma.width, r1);
            }
            return finalizeStep(next);
          }
        } else if (strictlyInFrame && insn.opName === "str" && insn.readsRegs.length >= 1) {
          const r0 = normalizeArm64Reg(insn.readsRegs[0]!);
          if (isCalleeSaved("aarch64", r0)) {
            invalidateOverlappingStackVals(next.stackVals, -off0, -off0 + storeBytes);
            invalidateOverlappingSavedSlots(next.savedSlots, -off0, -off0 + storeBytes);
            invalidateOverlappingSavedSlots(next.restorableSlots, -off0, -off0 + storeBytes);
            markInitializedStackBytes(next.initStackBytes, -off0, storeBytes);
            if (state.preservedRegs.has(r0)) {
              next.savedSlots.set(off0, r0);
              next.restorableSlots.set(off0, r0);
            }
            return finalizeStep(next);
          }
        }
      }

      // Register-indexed memory BT/BTS/BTR/BTC adds signed `floor(bit_offset / opWidth) * (opWidth / 8)`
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
        next.restorableSlots.clear();
        next.cmpFact = null;
        return finalizeStep(next);
      }
      if (
        spatialReadSafety &&
        enforceChecks &&
        isa === "x86_64" &&
        insn.opClass === "bittest" &&
        insn.srcReg !== null &&
        insn.memAccess.some((m) => m.kind === "read")
      ) {
        totalReadsChecked += 1;
        return fail(
          "core-unproved-read",
          insn.offset,
          `register-indexed memory bit-test '${insn.opName}' at 0x${insn.offset.toString(16)} applies a signed bit-offset address displacement not proved in bounds`,
        );
      }

      // Strict full read safety (when enabled): check EVERY explicit/implicit memory read including RMW!
      // `lea` is a pure address calculation (never dereferences memory), and x86-64 `pop`'s
      // implicit pre-increment `[rsp, rsp + 8)` source read was already checked above.
      if (spatialReadSafety && enforceChecks && insn.opName !== "lea") {
        for (let m = 0; m < insn.memAccess.length; m++) {
          const ma = insn.memAccess[m]!;
          if (isX64Pop && ma.kind === "read") continue;
          if (ma.kind === "read" || ma.kind === "readwrite") {
            totalReadsChecked += 1;
            const addrBaseDepth = isX64Pop ? nextDepth : curDepth;
            const readCheckDepth =
              isX64Pop || (isa === "aarch64" && insn.writeback === "pre" && ma.base === "sp")
                ? nextDepth
                : curDepth;
            const rAddr = evalMemAddr(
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
              rodataBaseVa,
              rodataEndVa,
              ma.indexSigned32 === true,
            );
            // Allow proved NUL-scan byte reads `[argv_str(id) + idx]`, `[argv_str_cursor]`,
            // and proved `argv_table`/`envp_table` pointer loads (`idx < argc` / `k < minArgc`).
            const isValidArgvScanByte =
              ma.width === 1 &&
              ma.base !== null &&
              ma.disp === 0 &&
              (() => {
                const bv = getReg(state, isa, ma.base!, curDepth);
                if (bv.kind === "cstr_ptr_lt" && ma.index === null) return true;
                if (bv.kind === "ptr" && bv.region === "argv_str" && bv.lo === 0 && bv.hi === 0) {
                  if (ma.index === null) return true;
                  if (bv.allocId >= 0 && ma.scale === 1) {
                    const iv = getReg(state, isa, ma.index, curDepth);
                    return isValidCstrScanIdx(iv, bv.allocId);
                  }
                }
                return false;
              })();
            const isValidArgvTableRead =
              ma.width === 8 &&
              ma.base !== null &&
              (() => {
                const bv = getReg(state, isa, ma.base!, curDepth);
                if (bv.kind !== "ptr" || bv.region !== "argv_table" || bv.lo !== 0 || bv.hi !== 0) return false;
                const tableKind: "argv" | "envp" = bv.allocId === -2 ? "envp" : "argv";
                if (ma.index !== null && ma.scale === 8 && ma.disp === 0) {
                  const iv = getReg(state, isa, ma.index, curDepth);
                  return iv.kind === "table_idx" && iv.table === tableKind;
                }
                if (ma.index === null && tableKind === "argv" && ma.disp >= 0 && ma.disp % 8 === 0) {
                  return ma.disp / 8 < state.minArgc;
                }
                return false;
              })();
            const isCertifiedJtLoad =
              certifiedJumpLoadOffsets !== undefined && certifiedJumpLoadOffsets.has(insn.offset);
            if (!isValidArgvScanByte && !isValidArgvTableRead && !isCertifiedJtLoad) {
              const rChk = checkReadableRange(
                rAddr,
                ma.width,
                null,
                readCheckDepth,
                state.savedSlots,
                state.liveAllocs,
                makeReadCtx(true, strictReadSafety),
              );
              if (!rChk.ok) {
                return fail(
                  rChk.reason.includes("uninitialized") ? "core-uninitialized-read" : "core-unproved-read",
                  insn.offset,
                  `read '${insn.opName}' at 0x${insn.offset.toString(16)} failed read safety: ${rChk.reason}`,
                );
              }
            }
            if (insn.opClass === "atomic" || insn.lockPrefix === true) {
              const reqAlign = Math.max(ma.width, ma.requiredAlign ?? 1);
              if (reqAlign > 1) {
                const aChk = checkAtomicNaturalAlign(isa, ma, rAddr, reqAlign, state, addrBaseDepth);
                if (!aChk.ok) {
                  return fail(
                    "core-unaligned-atomic",
                    insn.offset,
                    `atomic '${insn.opName}' at 0x${insn.offset.toString(16)} failed alignment check: ${aChk.reason}`,
                  );
                }
              }
            }
          }
        }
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
            rodataBaseVa,
            rodataEndVa,
            ma.indexSigned32 === true,
          );
          if (enforceChecks) {
            totalStoresChecked += 1;
            const chk = checkWritableRange(
              addr,
              ma.width,
              storeCheckDepth,
              state.savedSlots,
              state.liveAllocs,
              state.callerStackSlices,
            );
            if (!chk.ok) {
              return fail(
                "core-unproved-store",
                insn.offset,
                `store '${insn.opName}' at 0x${insn.offset.toString(16)} failed write safety: ${chk.reason}`,
              );
            }
            if (insn.opClass === "atomic" || insn.lockPrefix === true) {
              const reqAlign = Math.max(ma.width, ma.requiredAlign ?? 1);
              if (reqAlign > 1) {
                const aChk = checkAtomicNaturalAlign(isa, ma, addr, reqAlign, state, addrBaseDepth);
                if (!aChk.ok) {
                  return fail(
                    "core-unaligned-atomic",
                    insn.offset,
                    `atomic '${insn.opName}' at 0x${insn.offset.toString(16)} failed alignment check: ${aChk.reason}`,
                  );
                }
              }
            }
          }
          // Unconditionally clear EVERY tracked stack slot and saved slot overlapping this store before recording any exact slot.
          const isCondStore = isConditionalMemoryStore(insn);
          if (addr.kind === "ptr" && addr.region === "stack") {
            invalidateOverlappingStackVals(next.stackVals, addr.lo, addr.hi + ma.width);
            invalidateOverlappingSavedSlots(next.savedSlots, addr.lo, addr.hi + ma.width);
            invalidateOverlappingSavedSlots(next.restorableSlots, addr.lo, addr.hi + ma.width);
            if (addr.lo === addr.hi && !isCondStore) {
              markInitializedStackBytes(next.initStackBytes, addr.lo, ma.width);
            }
            if (
              addr.lo === addr.hi &&
              ma.width === 8 &&
              (insn.opName === "mov" || insn.opName === "str") &&
              insn.srcReg !== null
            ) {
              next.stackVals.set(-addr.lo, degradeForStackSpill(getReg(state, isa, insn.srcReg, curDepth)));
            }
          } else if (addr.kind === "ptr" && addr.region === "caller_stack" && addr.lo === addr.hi && !isCondStore) {
            const curSlice = next.callerStackSlices.get(addr.allocId);
            if (curSlice !== undefined) {
              const updatedInit = new Set<number>(curSlice.initBytes);
              markInitializedStackBytes(updatedInit, addr.lo, ma.width);
              next.callerStackSlices.set(addr.allocId, { lo: curSlice.lo, hi: curSlice.hi, initBytes: updatedInit });
            }
          } else if (addr.kind !== "ptr") {
            next.stackVals.clear();
            next.savedSlots.clear();
            next.restorableSlots.clear();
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
          insn.memAccess[0]!.index === null &&
          insn.memAccess[0]!.disp === 0 &&
          !insn.memAccess[0]!.ripRelative
        ) {
          const ma = insn.memAccess[0]!;
          const baseReg = normReg(isa, ma.base!);
          const baseVal = getReg(state, isa, ma.base!, curDepth);
          if (baseVal.kind === "ptr" && baseVal.region === "argv_str" && baseVal.lo === 0 && baseVal.hi === 0) {
            next.cmpFact = makeCmpFact(baseReg, 0, false, -1, null, baseVal.allocId, null, null, null, false, "nul_test");
          } else if (baseVal.kind === "cstr_ptr_lt") {
            next.cmpFact = makeCmpFact(baseReg, 0, false, -1, null, baseVal.strId, null, null, null, false, "nul_test");
          } else {
            next.cmpFact = null;
          }
        } else if (
          isa === "x86_64" &&
          op === "cmp" &&
          insn.immediate !== null &&
          insn.memAccess.length === 1 &&
          insn.memAccess[0]!.kind === "read" &&
          insn.memAccess[0]!.width === 8 &&
          insn.memAccess[0]!.base !== null &&
          insn.memAccess[0]!.index === null &&
          !insn.memAccess[0]!.ripRelative
        ) {
          const ma = insn.memAccess[0]!;
          const addr = evalMemAddr(isa, ma.base, null, 1, ma.disp, false, state, curDepth, insn.offset, insn.length, rodataBaseVa, rodataEndVa, false);
          if (addr.kind === "ptr" && addr.region === "context" && addr.lo === HOST_CONTEXT_LAYOUT.argcOffset && addr.hi === HOST_CONTEXT_LAYOUT.argcOffset) {
            next.cmpFact = makeCmpFact("__argc__", null, false, -1, null, -1, insn.immediate);
          } else {
            next.cmpFact = null;
          }
        } else if (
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
            if (r1Val.kind === "const") {
              next.cmpFact = makeCmpFact(r0, r1Val.value, false);
            } else if (r1Val.kind === "table_count") {
              next.cmpFact = makeCmpFact(r0, null, false, -1, r1Val.table);
            } else {
              const r1b = valBounds(r1Val);
              next.cmpFact =
                r1b !== null && Number.isFinite(r1b.hi) && r1b.hi >= -MAX_TRACKED_INT && r1b.hi <= MAX_TRACKED_INT
                  ? makeCmpFact(r0, null, false, -1, null, -1, null, null, r1b.hi, r1b.lo >= 0)
                  : null;
            }
          } else {
            next.cmpFact = null;
          }
        } else if (
          isa === "x86_64" &&
          op === "cmp" &&
          insn.memAccess.length === 0 &&
          insn.opWidth === 32 &&
          insn.immediate !== null &&
          insn.immediate >= 0 &&
          insn.immediate < 0x30 &&
          insn.readsRegs.length === 1
        ) {
          const rv = getReg(state, isa, insn.readsRegs[0]!, curDepth);
          if (rv.kind === "cstr_byte_sub") {
            if (rv.subImm > 0 && rv.subImm + insn.immediate <= 255) {
              next.cmpFact = makeCmpFact(rv.ptrReg, insn.immediate, false, -1, null, rv.strId, null, null, null, false, "shifted_range");
            } else {
              next.cmpFact = null;
            }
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
          if (isCalleeSaved(isa, w)) {
            next.preservedRegs.delete(w);
          }
          if (next.cmpFact !== null && next.cmpFact.reg === w) {
            next.cmpFact = null;
          }
          // Invalidate any `cstr_byte` in registers or stack slots whose index register `w` just changed.
          invalidateCstrBytesForIdx(next, w);
        }
      }

      if (insn.opClass === "atomic" || insn.lockPrefix === true) {
        next.cmpFact = null;
      }

      // Only refine an abstract value when the instruction writes strictly one non-SP register (`dst`).
      if (
        writtenNonSp.length === 1 &&
        dst !== null &&
        writtenNonSp[0] === dst &&
        insn.opClass !== "atomic" &&
        insn.lockPrefix !== true
      ) {
        const isNarrowX64 = isa === "x86_64" && insn.opWidth < 64;
        const is32BitZeroExtX64 = isa === "x86_64" && insn.opWidth === 32;
        const isNarrowArm64 = isa === "aarch64" && insn.opWidth < 64;

        if (op === "lea" && insn.memAccess.length === 1) {
          if (!isNarrowX64) {
            const ma = insn.memAccess[0]!;
            next.regs.set(
              dst,
              evalMemAddr(isa, ma.base, ma.index, ma.scale, ma.disp, ma.ripRelative, state, curDepth, insn.offset, insn.length, rodataBaseVa, rodataEndVa, ma.indexSigned32 === true),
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
          const addr = evalMemAddr(isa, ma.base, ma.index, ma.scale, ma.disp, ma.ripRelative, state, curDepth, insn.offset, insn.length, rodataBaseVa, rodataEndVa, ma.indexSigned32 === true);
          if (
            (isa === "aarch64" && op === "ldrb") ||
            (isa === "x86_64" && op === "movzx" && ma.width === 1 && is32BitZeroExtX64)
          ) {
            if (ma.base !== null && ma.disp === 0 && ma.index === null) {
              const baseVal = getReg(state, isa, ma.base, curDepth);
              if (baseVal.kind === "ptr" && baseVal.region === "argv_str" && baseVal.lo === 0 && baseVal.hi === 0) {
                next.regs.set(dst, { kind: "cstr_byte", strId: baseVal.allocId, idxReg: `__ptr__:${normReg(isa, ma.base)}` });
              } else if (baseVal.kind === "cstr_ptr_lt") {
                next.regs.set(dst, { kind: "cstr_byte", strId: baseVal.strId, idxReg: `__ptr__:${normReg(isa, ma.base)}` });
              } else {
                next.regs.set(dst, { kind: "interval", lo: 0, hi: 255 });
              }
            } else if (ma.base !== null && ma.index !== null && ma.scale === 1 && ma.disp === 0) {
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
            } else {
              next.regs.set(dst, { kind: "interval", lo: 0, hi: 255 });
            }
          } else if (!isNarrowX64 && !isNarrowArm64 && addr.kind === "ptr" && addr.region === "context" && addr.lo === addr.hi && ma.width === 8) {
            if (addr.lo === HOST_CONTEXT_LAYOUT.scratchPtrOffset) {
              next.regs.set(dst, { kind: "ptr", region: "scratch", lo: 0, hi: 0, allocId: -1 });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.scratchLenOffset) {
              next.regs.set(dst, { kind: "const", value: XPLAT_112K_LAYOUT.scratchBytes });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.argcOffset) {
              next.regs.set(dst, { kind: "table_count", table: "argv" });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.envcOffset) {
              next.regs.set(dst, { kind: "table_count", table: "envp" });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.argvPtrOffset) {
              next.regs.set(dst, { kind: "ptr", region: "argv_table", lo: 0, hi: 0, allocId: -1 });
            } else if (addr.lo === HOST_CONTEXT_LAYOUT.envpPtrOffset) {
              next.regs.set(dst, { kind: "ptr", region: "argv_table", lo: 0, hi: 0, allocId: -2 });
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
                (rv.kind === "cstr_bound" || rv.kind === "cstr_lt" || rv.kind === "cstr_byte" || rv.kind === "cstr_byte_sub" || rv.kind === "cstr_ptr_lt") &&
                sameArgvStrFamily(rv.strId, sid)
              ) {
                next.regs.set(rk, VAL_TOP);
              }
            }
            for (const [sk, sv] of next.stackVals) {
              if (
                (sv.kind === "cstr_bound" || sv.kind === "cstr_lt" || sv.kind === "cstr_byte" || sv.kind === "cstr_byte_sub" || sv.kind === "cstr_ptr_lt") &&
                sameArgvStrFamily(sv.strId, sid)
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
          } else if (
            ((is32BitZeroExtX64 && insn.srcReg === null) ||
              (isa === "aarch64" && op === "subs" && insn.opWidth === 32 && insn.srcReg !== null && insn.srcReg2 === null)) &&
            insn.immediate !== null &&
            insn.memAccess.length === 0
          ) {
            const lhsReg = isa === "aarch64" ? insn.srcReg! : dst;
            const lhsCur = getReg(state, isa, lhsReg, curDepth);
            if (
              isa === "x86_64" &&
              lhsCur.kind === "cstr_byte" &&
              lhsCur.idxReg.startsWith("__ptr__:") &&
              insn.immediate > 0 &&
              insn.immediate <= 255
            ) {
              const ptrReg = lhsCur.idxReg.slice("__ptr__:".length);
              next.regs.set(dst, { kind: "cstr_byte_sub", strId: lhsCur.strId, ptrReg, subImm: insn.immediate });
            } else {
              const lb = valBounds(lhsCur);
              if (lb !== null && lb.lo >= 0 && lb.hi <= 0x7fff_ffff && insn.immediate >= 0 && insn.immediate <= 0x7fff_ffff) {
                if (lb.lo >= insn.immediate) {
                  next.regs.set(dst, { kind: "interval", lo: lb.lo - insn.immediate, hi: lb.hi - insn.immediate });
                } else {
                  const nsHi = lb.hi - insn.immediate;
                  if (nsHi >= 0) {
                    next.cmpFact = makeCmpFact(dst, null, false, -1, null, -1, null, nsHi);
                  }
                }
              }
            }
          }
        } else if (op === "inc" && !isNarrowX64) {
          next.regs.set(dst, addOffset(getReg(state, isa, dst, curDepth), 1, 1));
        } else if (op === "dec" && !isNarrowX64) {
          next.regs.set(dst, addOffset(getReg(state, isa, dst, curDepth), -1, -1));
        } else if (op === "and" && insn.immediate !== null && insn.immediate >= 0 && (!isNarrowX64 || is32BitZeroExtX64)) {
          next.regs.set(dst, { kind: "interval", lo: 0, hi: insn.immediate });
        } else if (
          (op === "or" || op === "orr") &&
          insn.memAccess.length === 0 &&
          (!isNarrowX64 || is32BitZeroExtX64) &&
          (!isNarrowArm64 || insn.opWidth === 32)
        ) {
          const lhsVal = isa === "aarch64" && insn.srcReg !== null ? getReg(state, isa, insn.srcReg, curDepth) : getReg(state, isa, dst, curDepth);
          const rhsReg = isa === "aarch64" ? insn.srcReg2 : insn.srcReg;
          const rhsVal =
            insn.immediate !== null && rhsReg === null
              ? ({ kind: "const", value: insn.immediate } as const)
              : rhsReg !== null
                ? (isa === "aarch64" ? applyArm64Src2Modifier(getReg(state, isa, rhsReg, curDepth), insn) : getReg(state, isa, rhsReg, curDepth))
                : VAL_TOP;
          const lb = valBounds(lhsVal);
          const rb = valBounds(rhsVal);
          if (lb !== null && rb !== null && lb.lo >= 0 && rb.lo >= 0 && lb.hi <= 0x7fff_ffff && rb.hi <= 0x7fff_ffff) {
            const maxH = Math.max(lb.hi, rb.hi);
            const mask = maxH === 0 ? 0 : Math.pow(2, Math.floor(Math.log2(maxH)) + 1) - 1;
            next.regs.set(dst, { kind: "interval", lo: 0, hi: mask });
          }
        } else if (isa === "x86_64" && op === "imul" && insn.memAccess.length === 0 && !isNarrowX64) {
          // Sound transfer function (i): multiply by positive constant (`imul r, r, imm` or `imul r, r`).
          if (insn.immediate !== null && insn.immediate >= 1) {
            const srcVal = insn.srcReg !== null ? getReg(state, isa, insn.srcReg, curDepth) : getReg(state, isa, dst, curDepth);
            next.regs.set(dst, mulByPosConstAbsVal(srcVal, insn.immediate));
          } else if (insn.srcReg !== null) {
            const aVal = getReg(state, isa, dst, curDepth);
            const bVal = getReg(state, isa, insn.srcReg, curDepth);
            if (bVal.kind === "const" && bVal.value >= 1) {
              next.regs.set(dst, mulByPosConstAbsVal(aVal, bVal.value));
            } else if (aVal.kind === "const" && aVal.value >= 1) {
              next.regs.set(dst, mulByPosConstAbsVal(bVal, aVal.value));
            }
          }
        } else if (isa === "aarch64" && op === "mul" && insn.memAccess.length === 0 && !isNarrowArm64 && insn.srcReg !== null && insn.srcReg2 !== null) {
          const aVal = getReg(state, isa, insn.srcReg, curDepth);
          const bVal = getReg(state, isa, insn.srcReg2, curDepth);
          if (bVal.kind === "const" && bVal.value >= 1) {
            next.regs.set(dst, mulByPosConstAbsVal(aVal, bVal.value));
          } else if (aVal.kind === "const" && aVal.value >= 1) {
            next.regs.set(dst, mulByPosConstAbsVal(bVal, aVal.value));
          }
        } else if (isa === "x86_64" && op === "shl" && insn.memAccess.length === 0 && (!isNarrowX64 || is32BitZeroExtX64) && insn.immediate !== null && insn.shiftCountKind === "imm") {
          // Sound transfer function (ii): left-shift by non-negative constant (`0 <= shift <= 20`).
          const shifted = shlByConstAbsVal(getReg(state, isa, dst, curDepth), insn.immediate);
          if (is32BitZeroExtX64) {
            const sb = valBounds(shifted);
            next.regs.set(dst, sb !== null && sb.lo >= 0 && sb.hi <= 0xffff_ffff ? shifted : VAL_TOP);
          } else {
            next.regs.set(dst, shifted);
          }
        } else if (isa === "aarch64" && op === "lsl" && insn.memAccess.length === 0 && (!isNarrowArm64 || insn.opWidth === 32) && insn.srcReg !== null && insn.immediate !== null) {
          const shifted = shlByConstAbsVal(getReg(state, isa, insn.srcReg, curDepth), insn.immediate);
          if (insn.opWidth === 32) {
            const sb = valBounds(shifted);
            next.regs.set(dst, sb !== null && sb.lo >= 0 && sb.hi <= 0xffff_ffff ? shifted : VAL_TOP);
          } else {
            next.regs.set(dst, shifted);
          }
        }
      }

      return finalizeStep(next);
    };

    const computeEdgeState = (idx: number, outState: WsState, sIdx: number): WsState => {
      const insn = insns[idx]!;
      const succs = succMap.get(idx) ?? [];
      if (insn.branchKind === "jcc" && succs.length === 2) {
        const takenIdx = indexByOffset.get(insn.branchTarget as number)!;
        if (isa === "aarch64" && (insn.opName === "cbz" || insn.opName === "cbnz")) {
          return refineOnCbz(outState, isa, insn, sIdx === takenIdx);
        }
        if (insn.condition !== null) {
          return refineOnBranch(outState, insn.condition, sIdx === takenIdx);
        }
      }
      return outState;
    };

    // Ascending fixpoint iteration following Bourdoncle (1993) Weak Topological Ordering (WTO):
    // acyclic merges compute exact unwidened joins in topological order, while widening applies
    // strictly at WTO component heads (`MAX_ITERS_PER_FN = 256`, local engineering choice).
    const computeJoinedInState = (idx: number): WsState | undefined => {
      let acc: WsState | undefined = idx === entryIdx ? cloneState(initState) : undefined;
      const preds = predList.get(idx);
      if (preds !== undefined) {
        for (let pi = 0; pi < preds.length; pi++) {
          const pIdx = preds[pi]!;
          const pOut = nodeOutState.get(pIdx);
          if (pOut === undefined) continue;
          const edgeState = computeEdgeState(pIdx, pOut, idx);
          acc = acc === undefined ? cloneState(edgeState) : joinStates(acc, edgeState, false);
        }
      }
      return acc;
    };

    const stepVertex = (idx: number, state: WsState): WriteSafetyFailure | null => {
      const visits = (visitCounts.get(idx) ?? 0) + 1;
      visitCounts.set(idx, visits);
      if (visits > MAX_ITERS_PER_FN) {
        return fail(
          "core-write-safety-nonconvergent",
          insns[idx]!.offset,
          `write-safety abstract interpretation exceeded ${String(MAX_ITERS_PER_FN)} iterations at 0x${insns[idx]!.offset.toString(16)}`,
        );
      }
      const stepRes = stepInsn(idx, state, false);
      if ("ok" in stepRes) return stepRes;
      nodeOutState.set(idx, stepRes.next);
      return null;
    };

    const stabilizeWto = (elements: readonly WtoElement[]): WriteSafetyFailure | null => {
      for (let ei = 0; ei < elements.length; ei++) {
        const el = elements[ei]!;
        if (el.kind === "vertex") {
          const cand = computeJoinedInState(el.idx);
          if (cand === undefined) continue;
          inStates.set(el.idx, cand);
          const err = stepVertex(el.idx, cand);
          if (err !== null) return err;
        } else {
          let compIter = 0;
          while (true) {
            const candHead = computeJoinedInState(el.head);
            const prevHead = inStates.get(el.head);
            const headDirty =
              candHead !== undefined &&
              (prevHead === undefined || !isSubState(candHead, prevHead));

            let sideEntryDirty = false;
            for (let si = 0; si < el.sideEntries.length; si++) {
              const seIdx = el.sideEntries[si]!;
              const candSe = computeJoinedInState(seIdx);
              if (candSe === undefined) continue;
              const prevSe = inStates.get(seIdx);
              if (prevSe === undefined || !isSubState(candSe, prevSe)) {
                sideEntryDirty = true;
                break;
              }
            }

            if (!headDirty && !sideEntryDirty) {
              break;
            }

            if (candHead !== undefined) {
              const nextHead =
                prevHead === undefined
                  ? candHead
                  : joinStates(prevHead, candHead, compIter >= WIDEN_THRESHOLD);
              if (prevHead === undefined || !stateEquals(nextHead, prevHead) || headDirty) {
                inStates.set(el.head, nextHead);
                const headErr = stepVertex(el.head, nextHead);
                if (headErr !== null) return headErr;
              }
            }
            const bodyErr = stabilizeWto(el.body);
            if (bodyErr !== null) return bodyErr;
            compIter += 1;
            if (compIter > MAX_ITERS_PER_FN) {
              return fail(
                "core-write-safety-nonconvergent",
                insns[el.head]!.offset,
                `write-safety WTO component exceeded ${String(MAX_ITERS_PER_FN)} iterations at 0x${insns[el.head]!.offset.toString(16)}`,
              );
            }
          }
        }
      }
      return null;
    };

    const wtoErr = stabilizeWto(wto);
    if (wtoErr !== null) return wtoErr;

    const verifyPostFixpoint = (states: ReadonlyMap<number, WsState>): boolean => {
      const entrySt = states.get(entryIdx);
      if (entrySt === undefined || !isSubState(initState, entrySt)) {
        return false;
      }
      for (const idx of succMap.keys()) {
        if (!states.has(idx)) return false;
      }
      for (const [idx, st] of states) {
        const sRes = stepInsn(idx, st, false);
        if ("ok" in sRes) return false;
        const succs = succMap.get(idx) ?? [];
        for (let si = 0; si < succs.length; si++) {
          const sIdx = succs[si]!;
          const edgeState = computeEdgeState(idx, sRes.next, sIdx);
          const targetState = states.get(sIdx);
          if (targetState === undefined || !isSubState(edgeState, targetState)) {
            return false;
          }
        }
      }
      return true;
    };

    // Sound transfer function (iii): self-certifying descending narrowing pass for guarded loop back-edges.
    // Recomputes incoming states by unwidened join of predecessor edges (up to 16 iterations) and ONLY
    // commits the narrowed map after verifying EVERY CFG edge remains a valid post-fixpoint (`verifyPostFixpoint`).
    let activeStates = inStates;
    const candidateStates = new Map<number, WsState>();
    for (const [k, v] of inStates) candidateStates.set(k, cloneState(v));
    let narrowedAny = false;
    for (let round = 0; round < 16; round++) {
      const nextRound = new Map<number, WsState>();
      nextRound.set(entryIdx, cloneState(initState));
      let abortRound = false;
      for (const [idx, st] of candidateStates) {
        const sRes = stepInsn(idx, st, false);
        if ("ok" in sRes) {
          abortRound = true;
          break;
        }
        const succs = succMap.get(idx) ?? [];
        for (let si = 0; si < succs.length; si++) {
          const sIdx = succs[si]!;
          const edgeState = computeEdgeState(idx, sRes.next, sIdx);
          const curAcc = nextRound.get(sIdx);
          nextRound.set(sIdx, curAcc === undefined ? cloneState(edgeState) : joinStates(curAcc, edgeState, false));
        }
      }
      if (abortRound) break;
      let changed = false;
      for (const [k, nv] of nextRound) {
        const prev = candidateStates.get(k);
        if (prev === undefined || !stateEquals(nv, prev)) {
          candidateStates.set(k, nv);
          changed = true;
          narrowedAny = true;
        }
      }
      if (!changed) break;
    }
    if (narrowedAny && verifyPostFixpoint(candidateStates)) {
      activeStates = candidateStates;
    } else if (!verifyPostFixpoint(activeStates)) {
      // Mandatory fail-closed certification gate: never run enforcement on uncertified abstract states.
      return fail(
        "core-write-safety-nonconvergent",
        insns[entryIdx]!.offset,
        `write-safety abstract interpretation failed post-fixpoint certification at 0x${insns[entryIdx]!.offset.toString(16)}`,
      );
    }

    // Final verification pass: check every store, read, host buffer, contract call, and ret at the certified fixpoint!
    if (runEnforcePass) {
      for (const [idx, state] of activeStates) {
        const checkRes = stepInsn(idx, state, true, propagateSummaries);
        if ("ok" in checkRes) return checkRes;
      }
    } else if (propagateSummaries) {
      // Summary-only round inside a non-trivial tail-call SCC: propagate call/tail-call summaries at the fixpoint.
      for (const [idx, state] of activeStates) {
        const insn = insns[idx]!;
        if (insn.branchKind === "call" || insn.branchKind === "jmp") {
          const checkRes = stepInsn(idx, state, false, true);
          if ("ok" in checkRes) return checkRes;
        }
      }
    }
    return null;
  };

  for (let si = 0; si < sccsTopDown.length; si++) {
    const comp = sccsTopDown[si]!;
    if (comp.length === 1) {
      const err = analyzeEntryFunction(comp[0]!, true, true, false);
      if (err !== null) return err;
    } else {
      // Pure tail-call SCC (`depth === 0`): iterate entry summaries to a true fixpoint (widening
      // after the first round) and fail closed if summaries do not converge within the cap.
      // Never run the final enforcement pass using unconverged summaries.
      const maxSccRounds = Math.min(MAX_ITERS_PER_FN, Math.max(comp.length * 4 + 8, 64));
      let sccConverged = false;
      for (let round = 0; round < maxSccRounds; round++) {
        sccSummaryChanged = false;
        const widenNow = round >= 1;
        for (let ci = 0; ci < comp.length; ci++) {
          const fnOff = comp[ci]!;
          if (fnOff !== 0 && !helperEntrySummaries.has(fnOff)) continue;
          const err = analyzeEntryFunction(fnOff, true, false, widenNow);
          if (err !== null) return err;
        }
        if (!sccSummaryChanged) {
          sccConverged = true;
          break;
        }
      }
      if (!sccConverged) {
        return fail(
          "core-write-safety-nonconvergent",
          comp[0]!,
          `tail-call SCC entry summaries at 0x${comp[0]!.toString(16)} did not converge within ${String(maxSccRounds)} rounds`,
        );
      }
      for (let ci = 0; ci < comp.length; ci++) {
        const err = analyzeEntryFunction(comp[ci]!, false, true, false);
        if (err !== null) return err;
      }
    }
  }

  return {
    ok: true,
    isa,
    writeSafety: "proved-in-bounds",
    storesChecked: totalStoresChecked,
    readsChecked: totalReadsChecked,
    hostBuffersChecked: totalHostBuffersChecked,
    contractCallsChecked: totalContractCallsChecked,
    hostOpenReadOnly: allHostOpenReadOnly,
  };
}
