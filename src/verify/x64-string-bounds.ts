/**
 * Shared x86-64 string-instruction (`movs`/`stos`/`lods`/`scas`/`cmps`, with or without
 * `rep`/`repe`/`repne`) spatial-bounds proof and post-state abstract transfer helper.
 *
 * Designed as one audited foundation shared across both portable Xplat write-safety
 * (`src/xplat/write-safety.ts`) and native leaf verification (`src/verify/transfer.ts`,
 * `src/verify/transfer-ir.ts`, and `src/verify/bounds.ts`).
 *
 * Precedents:
 * - Hardware semantics: Intel 64 and IA-32 Architectures Software Developer's Manual
 *   (SDM Vol. 2A/2B: `REP`/`REPE`/`REPZ`/`REPNE`/`REPNZ`, `MOVS`, `STOS`, `LODS`,
 *   `SCAS`, `CMPS`) and System V AMD64 ABI §3.2.2 / Microsoft x64 ABI (`DF = 0` on
 *   function entry, exit, and across ABI-compliant calls).
 * - Abstract interval and relational bounds: Cousot & Cousot (POPL 1977) interval
 *   abstract interpretation with symbolic upper-bound relations and exact walk invariants
 *   (`off + w * rcx == lenScale * L + sum`).
 * - Bit-vector soundness: every spatial-bounds and post-state rule is backed by `QF_BV`
 *   verification conditions proved `unsat` over all 2^64 concrete 64-bit values in
 *   `src/verify/prove-transfers.ts` (Alive/Alive2 SMT transfer-soundness methodology).
 * - Local engineering choice: capping tracked repeat counts and byte spans at
 *   `MAX_TRACKED = 0xffffffff` keeps all intermediate products exact safe integers with
 *   zero `BigInt` and guarantees no 64-bit address or multiplication wrap.
 *
 * Zero imports from `src/xplat/`, `src/experimental/`, or `src/foreign/`; `scriptc --strict` safe.
 */
import { DEFAULT_ARCH, archGprIndex, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { MAX_ALIGN, clampAlign, gcdAlign } from "./align.ts";
import {
  MAX_TRACKED,
  clobberAllSpillSlots,
  evalWalkInterval,
  findRegBound,
  findRegionState,
  intVal,
  isInt,
  isLength,
  isPtr,
  markWritten,
  ptrAbsAlign,
  ptrBases,
  ptrOffAlign,
  ptrWalking,
  regionLength,
  regionWritable,
  topVal,
  withScaledUpper,
  type FlowState,
  type IntVal,
  type PtrVal,
  type RegVal,
  type Walk,
} from "./domain.ts";

export type X64StringFamily = "movs" | "stos" | "lods" | "scas" | "cmps";
export type X64StringPrefix = "none" | "rep" | "repe" | "repne";
export type X64StringElementBytes = 1 | 2 | 4 | 8;

export type X64StringOpSpec = {
  readonly family: X64StringFamily;
  readonly prefix: X64StringPrefix;
  readonly elementBytes: X64StringElementBytes;
  readonly opWidth: 8 | 16 | 32 | 64;
  /** True iff `rcx` governs repetition (`rep`/`repe`/`repne`). */
  readonly usesRcx: boolean;
  /** True iff repetition may stop early on ZF (`repe`/`repne` on `scas`/`cmps`). */
  readonly earlyStop: boolean;
  /** True iff `[rsi, rsi + count * w)` is read. */
  readonly readsSrc: boolean;
  /** True iff `[rdi, rdi + count * w)` is read (`scas`/`cmps`). */
  readonly readsDst: boolean;
  /** True iff `[rdi, rdi + count * w)` is written (`movs`/`stos`). */
  readonly writesDst: boolean;
  /** True iff `al`/`ax`/`eax`/`rax` is written (`lods`). */
  readonly writesRax: boolean;
  /** True iff `rsi` advances (`movs`/`lods`/`cmps`). */
  readonly advancesSrc: boolean;
  /** True iff `rdi` advances (`movs`/`stos`/`scas`/`cmps`). */
  readonly advancesDst: boolean;
  /** True iff arithmetic status flags are clobbered (`scas`/`cmps`). */
  readonly clobbersFlags: boolean;
};

export type X64StringCountBound = {
  /** Proven inclusive lower bound on repeat count (`0 <= lo <= hi <= MAX_TRACKED`). */
  readonly lo: number;
  /** Proven inclusive upper bound on repeat count (`0 <= lo <= hi <= MAX_TRACKED`). */
  readonly hi: number;
};

export type X64StringExcludedRange = {
  readonly lo: number;
  readonly hi: number;
  readonly label: string;
};

export type X64StringPtrRegionBound = {
  /** Region identifier for diagnostics (e.g. `"scratch"`, `"stack"`, `"buf"`, `"out"`). */
  readonly regionName: string;
  /** True iff the target region/allocation is live. */
  readonly live: boolean;
  /** True iff the pointer may still be null (refused fail-closed when `true`). */
  readonly nullable: boolean;
  /** True iff reads are permitted on this region. */
  readonly readable: boolean;
  /** True iff writes are permitted on this region. */
  readonly writable: boolean;
  /** Proven inclusive lower bound on the pointer's byte offset inside the region. */
  readonly offLo: number;
  /** Proven inclusive upper bound on the pointer's byte offset inside the region. */
  readonly offHi: number;
  /** Region's lowest valid byte offset (`0` for buffers/scratch/alloc/rodata; `-curDepth` for xplat stack). */
  readonly regionLo: number;
  /** Proven lower bound on the region's exclusive end offset (equals `regionEndHi` for constant-size regions). */
  readonly regionEndLo: number;
  /** Proven upper bound on the region's exclusive end offset (declared max span or fixed region size). */
  readonly regionEndHi: number;
  /**
   * Optional proven symbolic upper bound on `(ptr.off + count * elementBytes) - runtimeRegionEnd`.
   * When non-null and `<= 0`, proves `ptr.off + count * elementBytes <= runtimeRegionEnd` for every
   * concrete `runtimeRegionEnd` in `[regionEndLo, regionEndHi]`. Must only be supplied when proven
   * against THIS region's own length.
   */
  readonly maxEndMinusRegionEnd?: number | null;
  /**
   * Optional protected/excluded byte intervals inside `[regionLo, regionEndHi)` that must not
   * overlap any accessed byte (e.g., saved return-address and callee-saved register slots on stack).
   */
  readonly excludedRanges?: readonly X64StringExcludedRange[];
  /**
   * Optional fine-grained read-initialization check (e.g., xplat `strictReadSafety` stack-byte
   * initialization), invoked on the proved in-bounds `[accessLo, accessHi)` range when reading > 0 bytes.
   * Returns `null` when all bytes are initialized, or a failure reason string otherwise.
   */
  readonly checkInitializedRange?: (lo: number, hi: number) => string | null;
};

export type X64StringBoundsInput = {
  readonly spec: X64StringOpSpec;
  /** Must be `true` (explicitly proved `DF = 0`); `false` always fails closed. */
  readonly dfGuaranteedZero: boolean;
  /** Repeat count bound (`rcx`); required when `spec.usesRcx`, treated as `[1, 1]` when unprefixed. */
  readonly count: X64StringCountBound | null;
  /** Candidate region bounds for `rsi` (required non-empty when `spec.readsSrc`). */
  readonly src?: readonly X64StringPtrRegionBound[] | null;
  /** Candidate region bounds for `rdi` (required non-empty when `spec.readsDst || spec.writesDst`). */
  readonly dst?: readonly X64StringPtrRegionBound[] | null;
};

export type X64StringFailureCode =
  | "invalid-string-op"
  | "df-not-guaranteed-zero"
  | "unbounded-count"
  | "count-overflow"
  | "missing-pointer"
  | "unlive-region"
  | "nullable-pointer"
  | "region-permission"
  | "bounds-out-of-range"
  | "excluded-slot-overlap"
  | "uninitialized-read";

export type X64StringCheckedAccess = {
  readonly role: "src-read" | "dst-read" | "dst-write";
  readonly regionName: string;
  /** Inclusive lower bound of bytes that may be accessed. */
  readonly accessLo: number;
  /** Exclusive upper bound of bytes that may be accessed. */
  readonly accessHi: number;
  /** Inclusive lower bound of bytes guaranteed accessed on every execution (empty if `guaranteedLo === guaranteedHi`). */
  readonly guaranteedLo: number;
  /** Exclusive upper bound of bytes guaranteed accessed on every execution. */
  readonly guaranteedHi: number;
};

export type X64StringPostCount =
  | { readonly kind: "unchanged" }
  | { readonly kind: "interval"; readonly lo: number; readonly hi: number }
  | { readonly kind: "top" };

export type X64StringPostDelta =
  | { readonly kind: "unchanged" }
  | { readonly kind: "interval"; readonly lo: number; readonly hi: number }
  | { readonly kind: "top" };

export type X64StringPostIntervals = {
  readonly rcx: X64StringPostCount;
  readonly srcDelta: X64StringPostDelta;
  readonly dstDelta: X64StringPostDelta;
  readonly rax: "unchanged" | "u32" | "top";
  readonly clobbersFlags: boolean;
  readonly writesMemory: boolean;
};

export type X64StringBoundsSuccess = {
  readonly ok: true;
  readonly byteLenLo: number;
  readonly byteLenHi: number;
  readonly accesses: readonly X64StringCheckedAccess[];
  readonly post: X64StringPostIntervals;
};

export type X64StringBoundsFailure = {
  readonly ok: false;
  readonly code: X64StringFailureCode;
  readonly reason: string;
};

export type X64StringBoundsResult = X64StringBoundsSuccess | X64StringBoundsFailure;

export type X64StringPreservedWalk = {
  readonly regIdx: number;
  readonly walks: readonly Walk[];
};

export type X64StringFlowStep = {
  readonly spec: X64StringOpSpec | null;
  readonly writtenRegs: readonly string[];
  readonly clobbersFlags: boolean;
  readonly preservedWalks: readonly X64StringPreservedWalk[];
};

/** Parses `bytesHex` (space-separated or compact hex) into byte values, or null on invalid hex. */
function parseHexBytes(hex: string): number[] | null {
  const compact = hex.replace(/\s+/g, "");
  if (compact.length === 0 || (compact.length & 1) !== 0) {
    return null;
  }
  const out: number[] = [];
  for (let i = 0; i < compact.length; i += 2) {
    const hi = hexNibble(compact.charCodeAt(i));
    const lo = hexNibble(compact.charCodeAt(i + 1));
    if (hi < 0 || lo < 0) return null;
    out.push((hi << 4) | lo);
  }
  return out;
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function hasReg(regs: readonly string[], name: string): boolean {
  for (let i = 0; i < regs.length; i++) {
    if (regs[i] === name) return true;
  }
  return false;
}

function expectedOpcode(family: X64StringFamily, elementBytes: X64StringElementBytes): number {
  const isByte = elementBytes === 1;
  if (family === "movs") return isByte ? 0xa4 : 0xa5;
  if (family === "cmps") return isByte ? 0xa6 : 0xa7;
  if (family === "stos") return isByte ? 0xaa : 0xab;
  if (family === "lods") return isByte ? 0xac : 0xad;
  return isByte ? 0xae : 0xaf;
}

/**
 * Parses and strictly validates a decoded x86-64 string instruction (`movs`/`stos`/`lods`/
 * `scas`/`cmps`, with or without `rep`/`repe`/`repne`).
 *
 * Fails closed (`null`) on non-string instructions, `0x67` address-size overrides, `lock`
 * prefixes, segment overrides, invalid `0xf2` prefixes on `movs`/`stos`/`lods`, conflicting
 * `0xf2`/`0xf3` or `0x66`+`REX.W` prefixes, or decoded metadata/byte mismatches.
 */
export function parseX64StringOp(insn: DecodedInsn): X64StringOpSpec | null {
  if (insn.opClass !== "string") return null;
  if (insn.addr32 === true || insn.lockPrefix === true) return null;

  const op = insn.opName;
  if (op.length !== 5) return null;
  const stem = op.slice(0, 4);
  const suffix = op.charAt(4);

  let family: X64StringFamily;
  if (stem === "movs" || stem === "stos" || stem === "lods" || stem === "scas" || stem === "cmps") {
    family = stem;
  } else {
    return null;
  }

  let elementBytes: X64StringElementBytes;
  let opWidth: 8 | 16 | 32 | 64;
  if (suffix === "b") {
    elementBytes = 1;
    opWidth = 8;
  } else if (suffix === "w") {
    elementBytes = 2;
    opWidth = 16;
  } else if (suffix === "d") {
    elementBytes = 4;
    opWidth = 32;
  } else if (suffix === "q") {
    elementBytes = 8;
    opWidth = 64;
  } else {
    return null;
  }

  if (insn.opWidth !== opWidth) return null;

  const bytes = parseHexBytes(insn.bytesHex);
  if (bytes === null || bytes.length === 0) return null;

  const opcode = bytes[bytes.length - 1]!;
  if (opcode !== expectedOpcode(family, elementBytes)) return null;

  let hasF2 = false;
  let hasF3 = false;
  let hasOp16 = false;
  let hasRex = false;
  let rexW = false;
  for (let i = 0; i < bytes.length - 1; i++) {
    const b = bytes[i]!;
    if (hasRex) {
      // REX must immediately precede the opcode byte.
      return null;
    }
    if (b === 0xf3) {
      if (hasF3 || hasF2) return null;
      hasF3 = true;
    } else if (b === 0xf2) {
      if (hasF2 || hasF3) return null;
      hasF2 = true;
    } else if (b === 0x66) {
      if (hasOp16) return null;
      hasOp16 = true;
    } else if (b >= 0x40 && b <= 0x4f) {
      hasRex = true;
      rexW = (b & 0x08) !== 0;
    } else {
      // Refuse segment overrides, 0x67 addr32, 0xf0 lock, or any unexpected prefix.
      return null;
    }
  }

  // Validate operand-size prefix consistency with element width.
  if (hasOp16 && rexW) return null;
  if (elementBytes === 1) {
    if (hasOp16) return null;
  } else if (elementBytes === 2) {
    if (!hasOp16 || rexW) return null;
  } else if (elementBytes === 4) {
    if (hasOp16 || rexW) return null;
  } else {
    if (hasOp16 || !rexW) return null;
  }

  const isCmpOrScan = family === "scas" || family === "cmps";
  if (hasF2 && !isCmpOrScan) {
    // Intel SDM: F2 (REPNE) is only defined for CMPS/SCAS, never MOVS/STOS/LODS.
    return null;
  }

  let prefix: X64StringPrefix;
  if (hasF2) {
    prefix = "repne";
  } else if (hasF3) {
    prefix = isCmpOrScan ? "repe" : "rep";
  } else {
    prefix = "none";
  }

  const usesRcx = prefix !== "none";
  if (hasReg(insn.readsRegs, "rcx") !== usesRcx || hasReg(insn.writesRegs, "rcx") !== usesRcx) {
    return null;
  }

  const readsSrc = family === "movs" || family === "lods" || family === "cmps";
  const readsDst = family === "scas" || family === "cmps";
  const writesDst = family === "movs" || family === "stos";
  const writesRax = family === "lods";
  const advancesSrc = readsSrc;
  const advancesDst = readsDst || writesDst;

  return {
    family,
    prefix,
    elementBytes,
    opWidth,
    usesRcx,
    earlyStop: prefix === "repe" || prefix === "repne",
    readsSrc,
    readsDst,
    writesDst,
    writesRax,
    advancesSrc,
    advancesDst,
    clobbersFlags: isCmpOrScan,
  };
}

/** True iff `insn` explicitly clears the x86-64 Direction Flag (`cld`, `DF := 0`). */
export function isDirectionFlagResetInsn(insn: DecodedInsn): boolean {
  return insn.opClass === "flags" && insn.opName === "cld";
}

/**
 * True iff `insn` may set or overwrite the x86-64 Direction Flag (`DF`).
 * Fails closed on `std`, `popf`/`popfq`, `iret`/`iretq`, `sysret`, and any unknown `flags` op.
 */
export function maySetDirectionFlagInsn(insn: DecodedInsn): boolean {
  const op = insn.opName;
  if (op === "std" || op === "popf" || op === "popfq" || op === "iret" || op === "iretq" || op === "sysret") {
    return true;
  }
  if (insn.opClass === "flags") {
    return op !== "clc" && op !== "stc" && op !== "cld" && op !== "cmc" && op !== "pushf" && op !== "pushfq";
  }
  return false;
}

/** Abstract transfer for the `DF = 0` invariant across one x86-64 instruction. */
export function stepDirectionFlagZero(dfGuaranteedZero: boolean, insn: DecodedInsn): boolean {
  if (isDirectionFlagResetInsn(insn)) return true;
  if (maySetDirectionFlagInsn(insn)) return false;
  return dfGuaranteedZero;
}

/** Lattice meet for `DF = 0` at CFG join points (`DF = 0` holds iff proved on every incoming edge). */
export function joinDirectionFlagZero(a: boolean, b: boolean): boolean {
  return a && b;
}

function validateCountBound(
  spec: X64StringOpSpec,
  count: X64StringCountBound | null,
): { readonly ok: true; readonly lo: number; readonly hi: number; readonly byteLenLo: number; readonly byteLenHi: number } | X64StringBoundsFailure {
  const lo = spec.usesRcx ? (count !== null ? count.lo : Number.NaN) : 1;
  const hi = spec.usesRcx ? (count !== null ? count.hi : Number.NaN) : 1;
  if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 0 || lo > hi) {
    return {
      ok: false,
      code: "unbounded-count",
      reason: `string instruction '${spec.family}' requires a non-negative bounded repeat count in [0, ${String(MAX_TRACKED)}]`,
    };
  }
  if (hi > MAX_TRACKED) {
    return {
      ok: false,
      code: "count-overflow",
      reason: `repeat count upper bound ${String(hi)} exceeds tracked ceiling ${String(MAX_TRACKED)}`,
    };
  }
  const byteLenLo = lo * spec.elementBytes;
  const byteLenHi = hi * spec.elementBytes;
  if (!Number.isSafeInteger(byteLenLo) || !Number.isSafeInteger(byteLenHi) || byteLenHi > MAX_TRACKED) {
    return {
      ok: false,
      code: "count-overflow",
      reason: `string byte span ${String(hi)} * ${String(spec.elementBytes)} exceeds tracked ceiling ${String(MAX_TRACKED)}`,
    };
  }
  return { ok: true, lo, hi, byteLenLo, byteLenHi };
}

/**
 * Computes sound post-state register intervals and pointer deltas for an x86-64 string instruction.
 *
 * When `dfGuaranteedZero` is `false`, or when `usesRcx` and `count` is unbounded/overflowing,
 * pointer deltas and `rcx` degrade fail-closed to `"top"` (never claiming `rdi += rcx*w` when
 * `DF` may be 1 or `rcx*w` may wrap).
 *
 * Precedent: Intel SDM Vol. 2A/2B string-op semantics + Z3 `QF_BV` transfer proofs
 * (`rep_movs_stos_post_state_sound`, `rep_scas_cmps_post_state_and_walk_sound`,
 * `unprefixed_string_post_state_sound` in `src/verify/prove-transfers.ts`).
 */
export function computeX64StringPostIntervals(
  spec: X64StringOpSpec,
  dfGuaranteedZero: boolean,
  count: X64StringCountBound | null,
): X64StringPostIntervals {
  const validCount = validateCountBound(spec, count);

  let rcxPost: X64StringPostCount;
  if (!spec.usesRcx) {
    rcxPost = { kind: "unchanged" };
  } else if (!dfGuaranteedZero) {
    // Under unknown DF, fail closed rather than assuming forward termination facts.
    rcxPost = { kind: "top" };
  } else if (!spec.earlyStop) {
    // `rep movs`/`stos`/`lods` unconditionally repeat until `rcx == 0`.
    rcxPost = { kind: "interval", lo: 0, hi: 0 };
  } else if (validCount.ok) {
    // `repe`/`repne` `scas`/`cmps`: 0 iterations if `rcx == 0`, else `1 <= k <= rcx`.
    const rcxHi = validCount.lo >= 1 ? validCount.hi - 1 : validCount.hi;
    rcxPost = { kind: "interval", lo: 0, hi: rcxHi };
  } else {
    rcxPost = { kind: "top" };
  }

  let ptrDelta: X64StringPostDelta;
  if (!dfGuaranteedZero || !validCount.ok) {
    ptrDelta = { kind: "top" };
  } else if (!spec.usesRcx) {
    ptrDelta = { kind: "interval", lo: spec.elementBytes, hi: spec.elementBytes };
  } else if (!spec.earlyStop) {
    ptrDelta = { kind: "interval", lo: validCount.byteLenLo, hi: validCount.byteLenHi };
  } else {
    const minDelta = validCount.lo >= 1 ? spec.elementBytes : 0;
    ptrDelta = { kind: "interval", lo: minDelta, hi: validCount.byteLenHi };
  }

  let raxPost: "unchanged" | "u32" | "top" = "unchanged";
  if (spec.writesRax) {
    // `lodsd` zero-extends into 64-bit `rax` iff at least one iteration executes.
    const guaranteedOneIter = !spec.usesRcx || (validCount.ok && validCount.lo >= 1);
    raxPost = spec.elementBytes === 4 && guaranteedOneIter ? "u32" : "top";
  }

  return {
    rcx: rcxPost,
    srcDelta: spec.advancesSrc ? ptrDelta : { kind: "unchanged" },
    dstDelta: spec.advancesDst ? ptrDelta : { kind: "unchanged" },
    rax: raxPost,
    clobbersFlags: spec.clobbersFlags,
    writesMemory: spec.writesDst,
  };
}

function checkOperandRegions(
  spec: X64StringOpSpec,
  role: "src-read" | "dst-read" | "dst-write",
  regName: "rsi" | "rdi",
  regions: readonly X64StringPtrRegionBound[] | null | undefined,
  byteLenLo: number,
  byteLenHi: number,
  outAccesses: X64StringCheckedAccess[],
): X64StringBoundsFailure | null {
  if (regions === null || regions === undefined || regions.length === 0) {
    return {
      ok: false,
      code: "missing-pointer",
      reason: `string instruction '${spec.family}' requires a proven region pointer in ${regName}`,
    };
  }
  const needsWrite = role === "dst-write";
  const needsRead = role === "src-read" || role === "dst-read";

  for (let i = 0; i < regions.length; i++) {
    const r = regions[i]!;
    if (!r.live) {
      return {
        ok: false,
        code: "unlive-region",
        reason: `${regName} points to freed or non-live region '${r.regionName}'`,
      };
    }
    if (r.nullable) {
      return {
        ok: false,
        code: "nullable-pointer",
        reason: `${regName} into '${r.regionName}' may be the null pointer`,
      };
    }
    if (needsWrite && !r.writable) {
      return {
        ok: false,
        code: "region-permission",
        reason: `string write through ${regName} targets read-only region '${r.regionName}'`,
      };
    }
    if (needsRead && !r.readable) {
      return {
        ok: false,
        code: "region-permission",
        reason: `string read through ${regName} targets non-readable region '${r.regionName}'`,
      };
    }
    if (
      !Number.isInteger(r.offLo) ||
      !Number.isInteger(r.offHi) ||
      r.offLo > r.offHi ||
      !Number.isInteger(r.regionLo) ||
      !Number.isInteger(r.regionEndLo) ||
      !Number.isInteger(r.regionEndHi) ||
      r.regionLo > r.regionEndLo ||
      r.regionEndLo > r.regionEndHi
    ) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason: `unbounded or malformed offset/region bounds for ${regName} in '${r.regionName}'`,
      };
    }
    const maxSpan = r.regionEndHi - r.regionLo;
    if (!Number.isSafeInteger(maxSpan) || maxSpan > MAX_TRACKED) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason: `region '${r.regionName}' span exceeds tracked ceiling ${String(MAX_TRACKED)}`,
      };
    }
    if (r.offLo < r.regionLo) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason: `${regName} access in '${r.regionName}' starts at ${String(r.offLo)}, below region start ${String(r.regionLo)}`,
      };
    }
    const rawEndHi = r.offHi + byteLenHi;
    if (!Number.isSafeInteger(rawEndHi)) {
      return {
        ok: false,
        code: "count-overflow",
        reason: `${regName} end offset overflows exact integer bounds in '${r.regionName}'`,
      };
    }

    const relEnd = r.maxEndMinusRegionEnd ?? null;
    if (relEnd !== null && !Number.isInteger(relEnd)) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason: `non-integer symbolic bound for ${regName} in '${r.regionName}'`,
      };
    }

    let effectiveEndHi = rawEndHi;
    if (relEnd !== null && relEnd <= 0) {
      const symEndHi = r.regionEndHi + relEnd;
      if (Number.isSafeInteger(symEndHi) && symEndHi < effectiveEndHi) {
        effectiveEndHi = symEndHi;
      }
    }

    if (r.offLo > effectiveEndHi || effectiveEndHi > r.regionEndHi) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason:
          `${regName} access [${String(r.offLo)}, ${String(effectiveEndHi)}) exceeds '${r.regionName}' ` +
          `max bounds [${String(r.regionLo)}, ${String(r.regionEndHi)})`,
      };
    }
    if (!Number.isSafeInteger(effectiveEndHi - r.regionLo) || effectiveEndHi - r.regionLo > MAX_TRACKED) {
      return {
        ok: false,
        code: "count-overflow",
        reason: `${regName} reach in '${r.regionName}' exceeds tracked ceiling ${String(MAX_TRACKED)}`,
      };
    }

    const guardedByLength = rawEndHi <= r.regionEndLo;
    const guardedByRelative = relEnd !== null && relEnd <= 0;
    if (!guardedByLength && !guardedByRelative) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason:
          `${regName} access [${String(r.offLo)}, ${String(rawEndHi)}) is not proved within '${r.regionName}' ` +
          `minimum length [${String(r.regionLo)}, ${String(r.regionEndLo)}) and has no symbolic length bound`,
      };
    }

    if (byteLenHi > 0 && r.excludedRanges !== undefined) {
      for (let ei = 0; ei < r.excludedRanges.length; ei++) {
        const ex = r.excludedRanges[ei]!;
        if (r.offLo < ex.hi && ex.lo < effectiveEndHi) {
          return {
            ok: false,
            code: "excluded-slot-overlap",
            reason:
              `${regName} access [${String(r.offLo)}, ${String(effectiveEndHi)}) in '${r.regionName}' ` +
              `overlaps protected ${ex.label} [${String(ex.lo)}, ${String(ex.hi)})`,
          };
        }
      }
    }

    if (needsRead && byteLenHi > 0 && r.checkInitializedRange !== undefined) {
      const initErr = r.checkInitializedRange(r.offLo, effectiveEndHi);
      if (initErr !== null) {
        return {
          ok: false,
          code: "uninitialized-read",
          reason: initErr,
        };
      }
    }

    const exactStart = r.offLo === r.offHi;
    const guaranteedBytes = spec.earlyStop
      ? (byteLenLo >= spec.elementBytes ? spec.elementBytes : 0)
      : byteLenLo;
    const guaranteedLo = r.offLo;
    const guaranteedHi = exactStart && guaranteedBytes > 0 ? r.offLo + guaranteedBytes : r.offLo;

    outAccesses.push({
      role,
      regionName: r.regionName,
      accessLo: r.offLo,
      accessHi: effectiveEndHi,
      guaranteedLo,
      guaranteedHi,
    });
  }

  return null;
}

/**
 * Shared domain-agnostic spatial-bounds proof for x86-64 string instructions (`movs`/`stos`/
 * `lods`/`scas`/`cmps`, unprefixed or `rep`/`repe`/`repne`).
 *
 * Checks:
 * 1. `DF = 0` is explicitly proved (`dfGuaranteedZero === true`).
 * 2. Repeat count `rcx` (or `1` when unprefixed) is non-negative and `count * elementBytes <= MAX_TRACKED`.
 * 3. Every candidate region for `[rsi, rsi + count*w)` (when read) and `[rdi, rdi + count*w)`
 *    (when read or written) is live, non-null, properly permitted, within `[regionLo, runtimeRegionEnd)`
 *    (via concrete `regionEndLo` or per-region symbolic `maxEndMinusRegionEnd <= 0`), disjoint from
 *    every protected/excluded slot, and (when provided) initialized on reads.
 * 4. Computes sound post-state register intervals (`rcx = 0` for `rep movs`/`stos`/`lods`,
 *    `[0, rcxHi]` or `[0, rcxHi - 1]` for `repe`/`repne` `scas`/`cmps`, and forward pointer deltas).
 */
export function checkX64StringSpatialBounds(input: X64StringBoundsInput): X64StringBoundsResult {
  const { spec, dfGuaranteedZero, count, src, dst } = input;
  if (!dfGuaranteedZero) {
    return {
      ok: false,
      code: "df-not-guaranteed-zero",
      reason: `direction flag DF is not proved 0 for x86-64 string instruction '${spec.family}'`,
    };
  }

  const validCount = validateCountBound(spec, count);
  if (!validCount.ok) return validCount;

  const accesses: X64StringCheckedAccess[] = [];
  if (spec.readsSrc) {
    const srcErr = checkOperandRegions(
      spec,
      "src-read",
      "rsi",
      src,
      validCount.byteLenLo,
      validCount.byteLenHi,
      accesses,
    );
    if (srcErr !== null) return srcErr;
  }
  if (spec.writesDst) {
    const dstWriteErr = checkOperandRegions(
      spec,
      "dst-write",
      "rdi",
      dst,
      validCount.byteLenLo,
      validCount.byteLenHi,
      accesses,
    );
    if (dstWriteErr !== null) return dstWriteErr;
  } else if (spec.readsDst) {
    const dstReadErr = checkOperandRegions(
      spec,
      "dst-read",
      "rdi",
      dst,
      validCount.byteLenLo,
      validCount.byteLenHi,
      accesses,
    );
    if (dstReadErr !== null) return dstReadErr;
  }

  const post = computeX64StringPostIntervals(spec, true, { lo: validCount.lo, hi: validCount.hi });
  return {
    ok: true,
    byteLenLo: validCount.byteLenLo,
    byteLenHi: validCount.byteLenHi,
    accesses,
    post,
  };
}

/** Evaluates walk-tightened offset bounds for a native `PtrVal` (mirrors `bounds.ts:walkBounds`). */
function evalNativePtrWalkBounds(
  state: FlowState,
  value: PtrVal,
  related: boolean,
  scale: number,
  bias: number,
): { readonly offLo: number; readonly offHi: number; readonly maxOffMinusLen: number | null } {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen =
    related && scale === 1 && value.maxOffMinusLen !== null ? value.maxOffMinusLen - bias : null;

  for (let wi = 0; wi < value.walks.length; wi++) {
    const walk = value.walks[wi]!;
    if (walk.lenScale > 0 && !related) continue;
    if (walk.reg < 0 || walk.reg >= state.regs.length) continue;
    const counter = state.regs[walk.reg] as RegVal;
    if (!isInt(counter)) continue;

    let counter2: IntVal | null = null;
    if (walk.reg2 >= 0) {
      if (walk.reg2 >= state.regs.length) continue;
      const c2 = state.regs[walk.reg2] as RegVal;
      if (!isInt(c2)) continue;
      counter2 = c2;
    }

    const interval = evalWalkInterval(walk, counter, state.lenLo, state.lenHi, counter2);
    if (interval === null) continue;

    if (walk.reg2 >= 0 && counter2 !== null) {
      if (related && walk.coeff === 1 && walk.lenScale === scale) {
        const rel = walk.sum - counter.lo - counter2.lo - bias;
        if (Number.isSafeInteger(rel) && (maxOffMinusLen === null || rel < maxOffMinusLen)) {
          maxOffMinusLen = rel;
        }
      }
    } else if (walk.coeff > 0) {
      if (related && walk.lenScale === scale) {
        const prod = walk.coeff * counter.lo;
        const rel = walk.sum - prod - bias;
        if (Number.isSafeInteger(prod) && Number.isSafeInteger(rel) && (maxOffMinusLen === null || rel < maxOffMinusLen)) {
          maxOffMinusLen = rel;
        }
      }
    } else {
      const m = -walk.coeff;
      if (related && walk.lenScale === 0 && m === scale && counter.maxMinusLen !== null) {
        const prod = m * counter.maxMinusLen;
        const rel = walk.sum + prod - bias;
        if (Number.isSafeInteger(prod) && Number.isSafeInteger(rel) && (maxOffMinusLen === null || rel < maxOffMinusLen)) {
          maxOffMinusLen = rel;
        }
      }
    }

    if (interval.lo > offLo) offLo = interval.lo;
    if (interval.hi < offHi) offHi = interval.hi;
  }

  return { offLo, offHi, maxOffMinusLen };
}

/** Verifies every declared span driver on `candidateBase` matches `L` (mirrors `bounds.ts:733-765`). */
function regionDriversMatch(
  state: FlowState,
  candidateBase: string,
  related: boolean,
  arch: ArchDescriptor,
): string | null {
  const declared = findRegionState(state, candidateBase);
  if (declared === null) return null;
  if (related) {
    for (let d = 1; d < declared.drivers.length; d++) {
      const driver = declared.drivers[d]!;
      if (driver === state.lengthRegion) continue;
      const idx = archGprIndex(arch, driver);
      const other = idx < 0 ? null : (state.regs[idx] as RegVal);
      if (other === null || !isLength(other)) {
        return `region '${candidateBase}' is measured by ${driver}, which is not proven equal to the length variable`;
      }
    }
    return null;
  }
  if (declared.drivers.length > 0) {
    return `region '${candidateBase}' is measured by ${declared.drivers[0]!}, which is not proven equal to the length variable`;
  }
  return null;
}

/**
 * Derives the tightest sound symbolic upper bound `M` proving
 * `ptr.off + count * elementBytes <= runtimeRegionEnd + M`, or `null` when unavailable.
 * Only applies when `region.related` is true and drivers match THIS candidate region.
 */
function deriveNativeSymbolicEndBound(
  state: FlowState,
  ptr: PtrVal,
  candidateBase: string,
  walked: { readonly offLo: number; readonly offHi: number; readonly maxOffMinusLen: number | null },
  spec: X64StringOpSpec,
  rcxIdx: number,
  rcxVal: IntVal | null,
  related: boolean,
  regionScale: number,
  regionBias: number,
): number | null {
  if (!related) return null;
  let best: number | null = null;
  const record = (rel: number): void => {
    if (Number.isSafeInteger(rel) && (best === null || rel < best)) {
      best = rel;
    }
  };

  if (!spec.usesRcx) {
    if (walked.maxOffMinusLen !== null) {
      record(walked.maxOffMinusLen + spec.elementBytes);
    }
    return best;
  }

  const w = spec.elementBytes;
  if (ptr.base === candidateBase && ptrBases(ptr).length === 1) {
    for (let wi = 0; wi < ptr.walks.length; wi++) {
      const walk = ptr.walks[wi]!;
      if (walk.reg2 >= 0 || walk.coeff !== w || walk.lenScale !== regionScale) continue;
      if (walk.reg === rcxIdx) {
        // Exact walk `ptr.off + w * rcx == regionScale * L + walk.sum = E - regionBias + walk.sum`.
        record(walk.sum - regionBias);
      } else if (rcxIdx >= 0) {
        // Walk `ptr.off + w * wReg == regionScale * L + walk.sum` combined with `rcx + gap <= wReg`.
        const gap = findRegBound(state, rcxIdx, walk.reg);
        if (gap !== null && gap >= 0) {
          const gapBytes = w * gap;
          if (Number.isSafeInteger(gapBytes)) {
            record(walk.sum - gapBytes - regionBias);
          }
        }
      }
    }
  }

  // Direct symbolic count relation: `rcx <= L + rcxVal.maxMinusLen` and `w <= regionScale` (`L >= 0`).
  if (rcxVal !== null && rcxVal.maxMinusLen !== null && w <= regionScale) {
    const prod = w * rcxVal.maxMinusLen;
    if (Number.isSafeInteger(prod)) {
      record(walked.offHi + prod - regionBias);
    }
  }

  // Scaled count relation: `rcx <= scale * L + max` with `scale * w <= regionScale`.
  if (rcxVal !== null && rcxVal.scaledMaxMinusLen !== undefined) {
    const sc = rcxVal.scaledMaxMinusLen;
    if (sc.scale * w <= regionScale) {
      const prod = w * sc.max;
      if (Number.isSafeInteger(prod)) {
        record(walked.offHi + prod - regionBias);
      }
    }
  }

  return best;
}

function buildNativePtrBounds(
  state: FlowState,
  regName: "rsi" | "rdi",
  spec: X64StringOpSpec,
  rcxIdx: number,
  rcxVal: IntVal | null,
  arch: ArchDescriptor,
): { readonly ok: true; readonly bounds: readonly X64StringPtrRegionBound[] } | X64StringBoundsFailure {
  const regIdx = archGprIndex(arch, regName);
  const val: RegVal = regIdx >= 0 ? (state.regs[regIdx] as RegVal) : topVal();
  if (!isPtr(val)) {
    return {
      ok: false,
      code: "missing-pointer",
      reason: `string instruction '${spec.family}' through ${regName}, which is not a proven pointer to a declared region`,
    };
  }
  const candidates = ptrBases(val);
  const out: X64StringPtrRegionBound[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const base = candidates[i]!;
    const region = regionLength(state, base, arch);
    if (region === null) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason: `${regName} points into region '${base}', which has no declared bounding span`,
      };
    }
    const driverErr = regionDriversMatch(state, base, region.related, arch);
    if (driverErr !== null) {
      return {
        ok: false,
        code: "bounds-out-of-range",
        reason: driverErr,
      };
    }
    const walked = evalNativePtrWalkBounds(state, val, region.related, region.scale, region.bias);
    const maxEndMinusRegionEnd = deriveNativeSymbolicEndBound(
      state,
      val,
      base,
      walked,
      spec,
      rcxIdx,
      rcxVal,
      region.related,
      region.scale,
      region.bias,
    );
    out.push({
      regionName: base,
      live: true,
      nullable: val.nullable,
      readable: true,
      writable: regionWritable(state, base),
      offLo: walked.offLo,
      offHi: walked.offHi,
      regionLo: 0,
      regionEndLo: region.lenLo,
      regionEndHi: region.lenHi,
      maxEndMinusRegionEnd,
    });
  }
  return { ok: true, bounds: out };
}

/**
 * Native `FlowState` adapter for `checkX64StringSpatialBounds`.
 *
 * Extracts `rcx`, `rsi`, and `rdi` bounds (including multi-source `ptrBases`, span-driver
 * consistency, exact `Walk` invariants, and `regLeq` bounds) and delegates the entire spatial
 * proof to `checkX64StringSpatialBounds`.
 */
export function checkX64StringBoundsFlow(
  state: FlowState,
  insn: DecodedInsn,
  arch: ArchDescriptor = DEFAULT_ARCH,
  dfGuaranteedZero?: boolean,
): X64StringBoundsResult {
  if (arch.id !== "linux-x86_64") {
    return {
      ok: false,
      code: "invalid-string-op",
      reason: `x86-64 string-bounds helper refused non-x86-64 architecture '${arch.id}'`,
    };
  }
  const spec = parseX64StringOp(insn);
  if (spec === null) {
    return {
      ok: false,
      code: "invalid-string-op",
      reason: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} is not a valid x86-64 string instruction`,
    };
  }

  const dfZero = dfGuaranteedZero !== undefined ? dfGuaranteedZero : state.dfUnknown !== true;
  const rcxIdx = archGprIndex(arch, "rcx");
  const rcxRaw: RegVal = rcxIdx >= 0 ? (state.regs[rcxIdx] as RegVal) : topVal();
  const rcxVal: IntVal | null = isInt(rcxRaw) ? rcxRaw : null;
  const count: X64StringCountBound | null = spec.usesRcx
    ? (rcxVal !== null ? { lo: rcxVal.lo, hi: rcxVal.hi } : null)
    : { lo: 1, hi: 1 };

  let srcBounds: readonly X64StringPtrRegionBound[] | null = null;
  if (spec.readsSrc) {
    const sr = buildNativePtrBounds(state, "rsi", spec, rcxIdx, rcxVal, arch);
    if (!sr.ok) return sr;
    srcBounds = sr.bounds;
  }

  let dstBounds: readonly X64StringPtrRegionBound[] | null = null;
  if (spec.readsDst || spec.writesDst) {
    const dr = buildNativePtrBounds(state, "rdi", spec, rcxIdx, rcxVal, arch);
    if (!dr.ok) return dr;
    dstBounds = dr.bounds;
  }

  return checkX64StringSpatialBounds({
    spec,
    dfGuaranteedZero: dfZero,
    count,
    src: srcBounds,
    dst: dstBounds,
  });
}

function advanceNativePtrVal(
  before: FlowState,
  ptr: PtrVal,
  spec: X64StringOpSpec,
  delta: X64StringPostDelta,
  rcxIdx: number,
  rcxVal: IntVal | null,
  writtenMask: number,
  arch: ArchDescriptor,
): { readonly value: RegVal; readonly preservedWalks: readonly Walk[] } {
  if (ptr.nullable || delta.kind !== "interval") {
    return { value: topVal(), preservedWalks: [] };
  }
  const nextLo = ptr.offLo + delta.lo;
  let nextHi = ptr.offHi + delta.hi;
  if (!Number.isSafeInteger(nextLo) || !Number.isSafeInteger(nextHi) || nextLo < 0) {
    return { value: topVal(), preservedWalks: [] };
  }

  const candidates = ptrBases(ptr);
  let nextMaxOffMinusLen: number | null = null;
  if (candidates.length === 1) {
    const base = candidates[0]!;
    const region = regionLength(before, base, arch);
    if (
      region !== null &&
      region.related &&
      region.scale === 1 &&
      regionDriversMatch(before, base, true, arch) === null
    ) {
      const walked = evalNativePtrWalkBounds(before, ptr, true, 1, region.bias);
      const symEnd = deriveNativeSymbolicEndBound(
        before,
        ptr,
        base,
        walked,
        spec,
        rcxIdx,
        rcxVal,
        true,
        1,
        region.bias,
      );
      if (symEnd !== null) {
        const rel = symEnd + region.bias;
        if (Number.isSafeInteger(rel)) {
          nextMaxOffMinusLen = rel;
        }
        if (symEnd <= 0) {
          const tightHi = region.lenHi + symEnd;
          if (Number.isSafeInteger(tightHi) && tightHi < nextHi) {
            nextHi = tightHi;
          }
        }
      }
    }
  }

  if (nextHi > MAX_TRACKED || nextLo > nextHi) {
    return { value: topVal(), preservedWalks: [] };
  }

  let stepAlign: number = spec.elementBytes;
  if (delta.lo === 0 && delta.hi === 0) {
    stepAlign = MAX_ALIGN;
  } else if (delta.lo === delta.hi) {
    stepAlign = clampAlign(delta.lo);
  } else if (spec.usesRcx && !spec.earlyStop && rcxVal !== null) {
    stepAlign = clampAlign(rcxVal.align * spec.elementBytes);
  }
  const nextOffAlign = gcdAlign(ptrOffAlign(ptr), stepAlign);
  const nextAbsAlign = gcdAlign(ptrAbsAlign(ptr), stepAlign);

  const preservedWalks: Walk[] = [];
  if (!spec.usesRcx) {
    // Unprefixed string op shifts `ptr` by exact `+w`. Only preserve walks whose counter
    // register(s) are NOT overwritten by this instruction (e.g., `lods` overwrites `rax`,
    // `movs`/`cmps` overwrite `rsi`/`rdi`).
    for (let wi = 0; wi < ptr.walks.length; wi++) {
      const wk = ptr.walks[wi]!;
      if (wk.reg >= 0 && wk.reg < 32 && (writtenMask & (1 << wk.reg)) !== 0) continue;
      if (wk.reg2 >= 0 && wk.reg2 < 32 && (writtenMask & (1 << wk.reg2)) !== 0) continue;
      const shiftedSum = wk.sum + spec.elementBytes;
      if (Number.isSafeInteger(shiftedSum)) {
        preservedWalks.push({
          reg: wk.reg,
          reg2: wk.reg2,
          coeff: wk.coeff,
          lenScale: wk.lenScale,
          sum: shiftedSum,
        });
      }
    }
  } else if (spec.earlyStop && rcxIdx >= 0) {
    // `repe`/`repne` `scas`/`cmps`: `ptr_out = ptr + k*w` and `rcx_out = rcx - k`, so
    // `ptr_out + w * rcx_out == ptr + w * rcx` holds identically for all `0 <= k <= rcx`!
    for (let wi = 0; wi < ptr.walks.length; wi++) {
      const wk = ptr.walks[wi]!;
      if (wk.reg === rcxIdx && wk.reg2 < 0 && wk.coeff === spec.elementBytes) {
        preservedWalks.push({
          reg: wk.reg,
          reg2: wk.reg2,
          coeff: wk.coeff,
          lenScale: wk.lenScale,
          sum: wk.sum,
        });
      }
    }
  }

  const value = ptrWalking(
    nextLo,
    nextHi,
    nextMaxOffMinusLen,
    [],
    ptr.base,
    false,
    ptr.bases,
    ptr.align,
    nextOffAlign,
    nextAbsAlign,
  );
  return { value, preservedWalks };
}

/**
 * Applies the shared x86-64 string-instruction post-state transfer to `after` (`FlowState`).
 *
 * Used identically by BOTH `src/verify/transfer.ts` (`applyInsn`) and `src/verify/transfer-ir.ts`
 * (`makeIrStepInsnX64`) so native and IR shadow transfers remain in exact agreement.
 * Callers must run `syncWalks` and `syncRegRelations` with the returned `writtenRegs`, then call
 * `restoreX64StringPreservedWalks(after, step.preservedWalks)` so stale walks on untouched
 * registers are dropped while exact `ptr + w * rcx` walks on `rdi`/`rsi` are preserved.
 */
export function stepX64StringFlow(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn,
  arch: ArchDescriptor = DEFAULT_ARCH,
): X64StringFlowStep {
  const spec = arch.id === "linux-x86_64" ? parseX64StringOp(insn) : null;
  if (spec === null) {
    // Unknown/invalid string encoding: fail closed by clobbering all written regs, spills, and flags.
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const idx = archGprIndex(arch, insn.writesRegs[i]!);
      if (idx >= 0) {
        after.regs[idx] = topVal();
        markWritten(after, idx);
      }
    }
    clobberStringSpills(after);
    return {
      spec: null,
      writtenRegs: insn.writesRegs.slice(),
      clobbersFlags: true,
      preservedWalks: [],
    };
  }

  const dfZero = before.dfUnknown !== true;
  const rcxIdx = archGprIndex(arch, "rcx");
  const rsiIdx = archGprIndex(arch, "rsi");
  const rdiIdx = archGprIndex(arch, "rdi");
  const raxIdx = archGprIndex(arch, "rax");

  const rcxRaw: RegVal = rcxIdx >= 0 ? (before.regs[rcxIdx] as RegVal) : topVal();
  const rcxVal: IntVal | null = isInt(rcxRaw) ? rcxRaw : null;
  const count: X64StringCountBound | null = spec.usesRcx
    ? (rcxVal !== null ? { lo: rcxVal.lo, hi: rcxVal.hi } : null)
    : { lo: 1, hi: 1 };

  const post = computeX64StringPostIntervals(spec, dfZero, count);
  const writtenRegs: string[] = [];
  const preservedWalks: X64StringPreservedWalk[] = [];

  let writtenMask = 0;
  if (spec.usesRcx && rcxIdx >= 0 && rcxIdx < 32) writtenMask |= 1 << rcxIdx;
  if (spec.advancesSrc && rsiIdx >= 0 && rsiIdx < 32) writtenMask |= 1 << rsiIdx;
  if (spec.advancesDst && rdiIdx >= 0 && rdiIdx < 32) writtenMask |= 1 << rdiIdx;
  if (spec.writesRax && raxIdx >= 0 && raxIdx < 32) writtenMask |= 1 << raxIdx;

  if (spec.usesRcx && rcxIdx >= 0) {
    writtenRegs.push("rcx");
    if (post.rcx.kind === "interval") {
      const stepDown = spec.earlyStop && rcxVal !== null && rcxVal.lo >= 1 ? 1 : 0;
      const nextMaxRel =
        spec.earlyStop && rcxVal !== null && rcxVal.maxMinusLen !== null && Number.isSafeInteger(rcxVal.maxMinusLen - stepDown)
          ? rcxVal.maxMinusLen - stepDown
          : null;
      const align = post.rcx.lo === 0 && post.rcx.hi === 0 ? MAX_ALIGN : 1;
      let nextRcx = intVal(post.rcx.lo, post.rcx.hi, null, nextMaxRel, align);
      if (spec.earlyStop && rcxVal !== null && rcxVal.scaledMaxMinusLen !== undefined) {
        const sc = rcxVal.scaledMaxMinusLen;
        if (Number.isSafeInteger(sc.max - stepDown)) {
          nextRcx = withScaledUpper(nextRcx, { scale: sc.scale, max: sc.max - stepDown });
        }
      }
      after.regs[rcxIdx] = nextRcx;
    } else {
      after.regs[rcxIdx] = topVal();
    }
    markWritten(after, rcxIdx);
  }

  if (spec.advancesSrc && rsiIdx >= 0) {
    writtenRegs.push("rsi");
    const rsiBefore = before.regs[rsiIdx] as RegVal;
    if (isPtr(rsiBefore)) {
      const adv = advanceNativePtrVal(before, rsiBefore, spec, post.srcDelta, rcxIdx, rcxVal, writtenMask, arch);
      after.regs[rsiIdx] = adv.value;
      if (adv.preservedWalks.length > 0) {
        preservedWalks.push({ regIdx: rsiIdx, walks: adv.preservedWalks });
      }
    } else {
      after.regs[rsiIdx] = topVal();
    }
    markWritten(after, rsiIdx);
  }

  if (spec.advancesDst && rdiIdx >= 0) {
    writtenRegs.push("rdi");
    const rdiBefore = before.regs[rdiIdx] as RegVal;
    if (isPtr(rdiBefore)) {
      const adv = advanceNativePtrVal(before, rdiBefore, spec, post.dstDelta, rcxIdx, rcxVal, writtenMask, arch);
      after.regs[rdiIdx] = adv.value;
      if (adv.preservedWalks.length > 0) {
        preservedWalks.push({ regIdx: rdiIdx, walks: adv.preservedWalks });
      }
    } else {
      after.regs[rdiIdx] = topVal();
    }
    markWritten(after, rdiIdx);
  }

  if (spec.writesRax && raxIdx >= 0) {
    writtenRegs.push("rax");
    after.regs[raxIdx] = post.rax === "u32" ? intVal(0, MAX_TRACKED, null, null) : topVal();
    markWritten(after, raxIdx);
  }

  if (post.writesMemory) {
    // Conservatively invalidate tracked stack spills on memory-writing string ops (`movs`/`stos`).
    clobberStringSpills(after);
  }

  return {
    spec,
    writtenRegs,
    clobbersFlags: post.clobbersFlags,
    preservedWalks,
  };
}

/**
 * Re-attaches provably preserved walks on `rdi`/`rsi` after `syncWalks` has dropped stale walks
 * on untouched registers and spills.
 */
export function restoreX64StringPreservedWalks(
  after: FlowState,
  preservedWalks: readonly X64StringPreservedWalk[],
): void {
  for (let i = 0; i < preservedWalks.length; i++) {
    const entry = preservedWalks[i]!;
    if (entry.regIdx < 0 || entry.regIdx >= after.regs.length) continue;
    const cur = after.regs[entry.regIdx] as RegVal;
    if (!isPtr(cur) || cur.nullable) continue;
    const merged: Walk[] = cur.walks.slice();
    for (let wi = 0; wi < entry.walks.length; wi++) {
      const wk = entry.walks[wi]!;
      let dup = false;
      for (let mi = 0; mi < merged.length; mi++) {
        const m = merged[mi]!;
        if (m.reg === wk.reg && m.reg2 === wk.reg2 && m.coeff === wk.coeff && m.lenScale === wk.lenScale && m.sum === wk.sum) {
          dup = true;
          break;
        }
      }
      if (!dup) merged.push(wk);
    }
    after.regs[entry.regIdx] = ptrWalking(
      cur.offLo,
      cur.offHi,
      cur.maxOffMinusLen,
      merged,
      cur.base,
      cur.nullable,
      cur.bases,
      cur.align,
      ptrOffAlign(cur),
      ptrAbsAlign(cur),
    );
  }
}

function clobberStringSpills(state: FlowState): void {
  clobberAllSpillSlots(state.frame.slots);
  if (state.frame.dynamicAlign !== undefined) {
    clobberAllSpillSlots(state.frame.dynamicAlign.slots);
  }
}
