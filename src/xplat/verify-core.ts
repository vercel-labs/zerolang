/**
 * Phase 2 `verify-core` static verifier for OS-free portable zerolang cores (`arch-x86_64`
 * and `arch-aarch64`).
 *
 * Enforces:
 * - Fail-closed decoding via zerolang's existing x86-64 and AArch64 decoders.
 * - Zero raw syscalls (`syscall`/`svc`), zero `std`, zero AArch64 `x18`/`w18`, zero
 *   indirect branches/calls, zero x86-64 below-SP red-zone accesses, zero dynamic SP moves.
 * - Direct `call`/`bl` only into declared `allowed_host_slots` (`0..32`), refusing
 *   reserved slots (`33..63`), undeclared slots, and non-call jumps into the host table.
 * - Balanced stack depth at every CFG join and `ret`, AArch64 16 B `sp` alignment at
 *   every `bl`/`ret`, callee-saved preservation across `ret`, cycle-free internal call
 *   graph, and static total stack depth `<= MAX_PORTABLE_STACK_BYTES` (192 KiB).
 * - Full post-call clobber tracking including `xmm`/`ymm`/`zmm`/`k0..k7` on x86-64 and
 *   `x1..x17`, `x30`, `v0..v7`, `v16..v31`, and upper 64 bits of `v8..v15` on AArch64.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import type { DecodedInsn, SubRegKind } from "../arch/insn.ts";
import { certifyJumpTablesSelfContained } from "../verify/bounds.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import { MODULE_ARM64_PROFILE } from "../verify/isa-arm64.ts";
import { MODULE_PROFILE, type LeafProfile } from "../verify/isa-profile.ts";
import {
  ARM64_FEAT_CRC32,
  ARM64_FEAT_DOTPROD,
  cpuLevelRank,
  lookupArm64FormPolicy,
  lookupX64FormPolicy,
  scanArm64RequiredFeatures,
  scanX64RequiredIsaBytes,
  x64LevelToFeatureMask,
  type CpuLevel,
} from "../verify/isa-policy.ts";
import type { JumpTableContext } from "../verify/jump-tables.ts";
import { maySetDirectionFlagInsn, parseX64StringOp } from "../verify/x64-string-bounds.ts";

import {
  HOST_ACTIVE_SLOT_COUNT,
  XPLAT_112K_LAYOUT,
  resolveAllowedHostSlots,
  resolvePortableLayout,
  slotIndexFromOffset,
  type HostSlotSpec,
} from "./host-abi.ts";
import {
  XPLAT_GUI_V1_LAYOUT,
  activeSlotCountForProfiles,
  hasAppV1Profile,
  resolveHostSlotsWithProfiles,
} from "./app-v1.ts";
import {
  MAX_PORTABLE_STACK_BYTES,
  MAX_PROBED_PORTABLE_STACK_BYTES,
  STACK_PROBE_PAGE_BYTES,
  type IsaId,
} from "./targets.ts";
import type { CoreEntryMode } from "./receipt.ts";

export type PortableCpuLevel =
  | "x86-64-v1"
  | "x86-64-v2"
  | "x86-64-v3"
  | "x86-64-v4"
  | "armv8.0-a"
  | "armv8.2-a";

export type ResolvedPortableCpuLevel =
  | { readonly ok: true; readonly portableLevel: PortableCpuLevel; readonly policyLevel: CpuLevel }
  | { readonly ok: false; readonly code: string; readonly message: string };

/** Resolves and validates an opt-in portable CPU level against the core's ISA fail-closed. */
export function resolvePortableCpuLevel(isa: IsaId, rawLevel?: string): ResolvedPortableCpuLevel {
  if (isa === "x86_64") {
    const level = rawLevel ?? "x86-64-v1";
    if (level === "x86-64-v1" || level === "x86-64-v2" || level === "x86-64-v3" || level === "x86-64-v4") {
      return { ok: true, portableLevel: level, policyLevel: level };
    }
    return {
      ok: false,
      code: "core-unknown-cpu-level",
      message: `unsupported x86_64 cpuLevel '${level}' (expected x86-64-v1, x86-64-v2, x86-64-v3, or x86-64-v4)`,
    };
  }
  const level = rawLevel ?? "armv8.0-a";
  if (level === "armv8.0-a" || level === "armv8-a") {
    return { ok: true, portableLevel: "armv8.0-a", policyLevel: "armv8-a" };
  }
  if (level === "armv8.2-a") {
    return { ok: true, portableLevel: "armv8.2-a", policyLevel: "armv8-a" };
  }
  return {
    ok: false,
    code: "core-unknown-cpu-level",
    message: `unsupported aarch64 cpuLevel '${level}' (expected armv8.0-a or armv8.2-a)`,
  };
}

export type PlacedCoreRange = {
  readonly rangeStart: number;
  readonly rangeEnd: number;
  readonly entryOffset: number;
  readonly stackBytes: number;
  readonly preserves: readonly string[];
};

/**
 * Fail-closed decoded instruction budget for authored portable cores (`256K` instructions).
 * Placed verified catalog ranges are skipped from authored decoding, so composed apps up to
 * 16 MiB (`core_code`) + 64 MiB (`core_rodata`) verify cleanly while hostile multi-MiB cores
 * cannot force multi-million `DecodedInsn` allocations.
 */
export const MAX_PORTABLE_CORE_INSNS = 262_144;

/** Fail-closed per-slice decoded instruction budget for verified placed catalog routines (`64 KiB` max leaf). */
export const MAX_PORTABLE_PLACED_SLICE_INSNS = 65_536;

/**
 * Architectural lower bound on instructions in `byteLength` bytes (`4 B`/insn on AArch64;
 * max `15 B`/insn on x86-64). Enables O(1) fail-closed rejection before decoding hostile cores.
 */
export function minPossibleInsnCount(isa: IsaId, byteLength: number): number {
  if (byteLength <= 0) return 0;
  return isa === "aarch64" ? Math.ceil(byteLength / 4) : Math.ceil(byteLength / 15);
}

export type VerifyCoreOptions = {
  readonly isa: IsaId;
  readonly bytes: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly activeProfiles?: readonly string[];
  readonly entryMode?: CoreEntryMode;
  readonly maxStackBytes?: number;
  /** Optional decoded instruction budget for authored segments (clamped to `[1, MAX_PORTABLE_CORE_INSNS]`). */
  readonly maxInsns?: number;
  /**
   * When `true` (or automatically whenever `maxStackBytes > MAX_PORTABLE_STACK_BYTES`),
   * requires every stack allocation exceeding `STACK_PROBE_PAGE_BYTES` (4 KiB) to touch
   * each 4 KiB page sequentially via `[rsp/sp + disp]` / `push` / pre-index `stp`
   * (Microsoft Win64 prolog / GCC `-fstack-clash-protection` precedent).
   */
  readonly requireStackProbe?: boolean;
  readonly cpuLevel?: string;
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
  /** Optional raw `.rodata` bytes used to certify constant read-only jump tables (`certifyJumpTablesSelfContained`). */
  readonly rodataBytes?: readonly number[] | Uint8Array;
  /** Override distance from `core_base` to `rodata_base` (defaults to layout's `rodataOffsetFromCore`). */
  readonly rodataOffsetFromCore?: number;
  /**
   * Internal composed-mode switch: when `true` and `entryMode !== "leaf"`, defers
   * clearing `savedSlots` on non-SP memory stores / calls to Phase 3 (`verifyWriteSafety`),
   * which proves per-instruction store disjointness from `savedSlots` and verifies
   * callee-saved preservation at every `ret`. Standalone `verifyCore` keeps this `false`.
   */
  readonly deferCalleeSpillCheck?: boolean;
  /**
   * Verified placed catalog routine ranges (`[rangeStart, rangeEnd)`) already proved by
   * `verifyContractBytes`. Authored code outside these ranges may only reach `entryOffset`
   * via direct `call`/`bl` (never `jmp`/`jcc`, fallthrough, or mid-range entry).
   */
  readonly placedRanges?: readonly PlacedCoreRange[];
  /**
   * Leaf-mode entry pointer parameter registers declared disjoint from the callee's stack
   * frame by a verified catalog contract. Ignored unless `entryMode === "leaf"`.
   */
  readonly nonStackPtrRegs?: readonly string[];
  /**
   * Leaf-mode entry integer parameter registers declared non-pointers by a verified catalog
   * contract. Ignored unless `entryMode === "leaf"`.
   */
  readonly nonStackIntRegs?: readonly string[];
  /**
   * Optional per-instruction byte offsets of non-SP stores whose full write ranges have already
   * been proved strictly outside the local stack frame `[rsp, entry_rsp)` by the full contract
   * memory-bounds prover (`verifyContractBytes`). Empty by default.
   */
  readonly provedNonStackStoreOffsets?: ReadonlySet<number>;
};

export type VerifyCoreSuccess = {
  readonly ok: true;
  readonly isa: IsaId;
  readonly cpuLevel: PortableCpuLevel;
  readonly insnCount: number;
  readonly functionEntries: readonly number[];
  readonly calledHostSlots: readonly string[];
  readonly maxStackBytes: number;
  readonly coreMainReturns: boolean;
  /** Certified jump-table targets keyed by `jmp_indirect` byte offset (omitted when empty). */
  readonly certifiedJumpTargets?: ReadonlyMap<number, readonly number[]>;
  /** Certified jump-table `.rodata` load instruction byte offsets (omitted when empty). */
  readonly certifiedJumpLoadOffsets?: ReadonlySet<number>;
};

export type VerifyCoreFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type VerifyCoreResult = VerifyCoreSuccess | VerifyCoreFailure;

const X64_ARG_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const ARM64_ARG_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];

const X64_CALLEE_SAVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
const ARM64_CALLEE_SAVED: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
  "v8_lo", "v9_lo", "v10_lo", "v11_lo", "v12_lo", "v13_lo", "v14_lo", "v15_lo",
];

const ALL_ARITH_FLAGS: readonly string[] = [
  "flag:cf",
  "flag:zf",
  "flag:sf",
  "flag:of",
  "flag:pf",
];

const X64_FULL_FLAG_PRODUCERS: ReadonlySet<string> = new Set([
  "add", "sub", "adc", "sbb", "cmp", "neg", "and", "or", "xor", "test",
  "comisd", "comiss", "ucomisd", "ucomiss",
]);

const ARM64_FLAG_PRODUCERS: ReadonlySet<string> = new Set([
  "adds", "subs", "adcs", "sbcs", "ands", "bics",
  "cmn", "cmp", "tst", "fcmp", "fcmpe", "ccmp", "ccmn", "negs", "ngcs",
]);

function deleteAllFlags(defined: Set<string>): void {
  for (let i = 0; i < ALL_ARITH_FLAGS.length; i++) {
    defined.delete(ALL_ARITH_FLAGS[i]!);
  }
}

function addAllFlags(defined: Set<string>, isa: IsaId): void {
  defined.add("flag:cf");
  defined.add("flag:zf");
  defined.add("flag:sf");
  defined.add("flag:of");
  if (isa === "x86_64") {
    defined.add("flag:pf");
  }
}

/**
 * Updates exact per-flag definedness (`cf`, `zf`, `sf`, `of`, `pf`) according to the
 * instruction's ISA-specific architectural flag writes. Fail-closed: any unrecognized
 * flag-modifying instruction undefines all arithmetic flags rather than assuming they
 * are defined.
 */
function applyFlagWrites(isa: IsaId, insn: DecodedInsn, defined: Set<string>): void {
  const op = insn.opName;

  if (isa === "aarch64") {
    // On AArch64, ONLY explicit S-form and compare instructions update NZCV;
    // non-S arithmetic (`add`, `sub`, `and`, `neg`, etc.) never writes flags.
    if (ARM64_FLAG_PRODUCERS.has(op)) {
      addAllFlags(defined, "aarch64");
      return;
    }
    if (insn.flagEffect === "none") {
      return;
    }
    // Fail-closed: unknown AArch64 flag-touching op undefines NZCV.
    deleteAllFlags(defined);
    return;
  }

  // x86-64 flag-write semantics:
  // Direction-flag-only ops (`cld`, `std`) never write arithmetic flags.
  if (op === "cld" || op === "std") {
    return;
  }

  // Carry-flag-only ops write CF and leave ZF/SF/OF/PF untouched.
  if (op === "clc" || op === "stc" || op === "cmc") {
    defined.add("flag:cf");
    return;
  }

  // Bit-test ops write CF and leave OF/SF/ZF/PF undefined.
  if (op === "bt" || op === "bts" || op === "btr" || op === "btc") {
    defined.add("flag:cf");
    defined.delete("flag:zf");
    defined.delete("flag:sf");
    defined.delete("flag:of");
    defined.delete("flag:pf");
    return;
  }

  // `inc` and `dec` on x86-64 update ZF/SF/OF/PF and leave CF untouched.
  if (op === "inc" || op === "dec") {
    defined.add("flag:zf");
    defined.add("flag:sf");
    defined.add("flag:of");
    defined.add("flag:pf");
    return;
  }

  if (X64_FULL_FLAG_PRODUCERS.has(op)) {
    addAllFlags(defined, "x86_64");
    return;
  }

  // Shifts and rotates on x86-64: architectural count masking is `& 0x3f` for 64-bit
  // operands and `& 0x1f` for 8/16/32-bit operands. An effective count of 0 leaves ALL
  // flags untouched; count > 1 leaves OF undefined; shift count >= opWidth leaves CF undefined.
  if (op === "shl" || op === "sal" || op === "shr" || op === "sar") {
    const shiftMask = insn.opWidth === 64 ? 0x3f : 0x1f;
    const effCount = insn.immediate !== null ? insn.immediate & shiftMask : 0;
    if (insn.shiftCountKind === "one" || (insn.shiftCountKind === "imm" && effCount === 1)) {
      addAllFlags(defined, "x86_64");
    } else if (insn.shiftCountKind === "imm" && effCount > 1) {
      if (effCount < insn.opWidth) defined.add("flag:cf");
      else defined.delete("flag:cf");
      defined.add("flag:zf");
      defined.add("flag:sf");
      defined.delete("flag:of");
      defined.add("flag:pf");
    } else if (insn.shiftCountKind === "reg") {
      // Variable count may be 0 (preserves existing flags), > 1 (undefines OF), or >= opWidth (undefines CF).
      defined.delete("flag:of");
      defined.delete("flag:cf");
    }
    return;
  }

  if (op === "rol" || op === "ror" || op === "rcl" || op === "rcr") {
    const shiftMask = insn.opWidth === 64 ? 0x3f : 0x1f;
    const masked = insn.immediate !== null ? insn.immediate & shiftMask : 0;
    const effCount =
      op === "rcl" || op === "rcr"
        ? insn.opWidth === 8
          ? masked % 9
          : insn.opWidth === 16
            ? masked % 17
            : masked
        : masked;
    if (insn.shiftCountKind === "one" || (insn.shiftCountKind === "imm" && effCount === 1)) {
      defined.add("flag:cf");
      defined.add("flag:of");
    } else if (insn.shiftCountKind === "imm" && effCount > 1) {
      defined.add("flag:cf");
      defined.delete("flag:of");
    } else if (insn.shiftCountKind === "reg") {
      defined.delete("flag:of");
    }
    return;
  }

  // Multiply/divide/bit-scan ops leave most or all arithmetic flags undefined.
  if (op === "mul" || op === "imul") {
    defined.add("flag:cf");
    defined.add("flag:of");
    defined.delete("flag:zf");
    defined.delete("flag:sf");
    defined.delete("flag:pf");
    return;
  }
  if (op === "bsf" || op === "bsr") {
    defined.add("flag:zf");
    defined.delete("flag:cf");
    defined.delete("flag:sf");
    defined.delete("flag:of");
    defined.delete("flag:pf");
    return;
  }
  if (op === "div" || op === "idiv") {
    deleteAllFlags(defined);
    return;
  }

  if (insn.flagEffect === "cmp" || insn.flagEffect === "test" || insn.flagEffect === "zero_only") {
    addAllFlags(defined, "x86_64");
    return;
  }
  if (insn.flagEffect === "clobber") {
    // Fail-closed: unknown flag-clobbering instruction undefines all arithmetic flags.
    deleteAllFlags(defined);
  }
}

/** Appends exact per-flag keys read by an instruction (fail-closed on unknown conditions). */
function pushRequiredFlagKeys(isa: IsaId, insn: DecodedInsn, keys: string[]): void {
  const op = insn.opName;
  if (
    insn.opClass === "alu_carry" ||
    op === "adc" ||
    op === "sbb" ||
    op === "adcs" ||
    op === "sbcs" ||
    op === "sbc" ||
    op === "ngc" ||
    op === "ngcs" ||
    op === "cmc" ||
    op === "rcl" ||
    op === "rcr"
  ) {
    keys.push("flag:cf");
  }

  const isCondFlagReader =
    (insn.condition !== null &&
      op !== "cbz" &&
      op !== "cbnz" &&
      op !== "tbz" &&
      op !== "tbnz" &&
      insn.condition !== "al" &&
      insn.condition !== "nv") ||
    (insn.branchKind === "jcc" && op !== "cbz" && op !== "cbnz" && op !== "tbz" && op !== "tbnz") ||
    (isa === "x86_64" && (insn.opClass === "cmov" || insn.opClass === "setcc"));

  if (!isCondFlagReader) return;

  const cond = insn.condition;
  if (cond === "e" || cond === "ne" || cond === "eq" || cond === "z" || cond === "nz") {
    keys.push("flag:zf");
    return;
  }
  if (
    cond === "b" || cond === "ae" || cond === "c" || cond === "nc" ||
    cond === "nae" || cond === "nb" || cond === "hs" || cond === "lo" ||
    cond === "cs" || cond === "cc"
  ) {
    keys.push("flag:cf");
    return;
  }
  if (cond === "be" || cond === "a" || cond === "na" || cond === "nbe" || cond === "hi" || cond === "ls") {
    keys.push("flag:cf", "flag:zf");
    return;
  }
  if (cond === "s" || cond === "ns" || cond === "mi" || cond === "pl") {
    keys.push("flag:sf");
    return;
  }
  if (cond === "o" || cond === "no" || cond === "vs" || cond === "vc") {
    keys.push("flag:of");
    return;
  }
  if (cond === "p" || cond === "np" || cond === "pe" || cond === "po") {
    keys.push("flag:pf");
    return;
  }
  if (cond === "l" || cond === "ge" || cond === "nge" || cond === "nl" || cond === "lt") {
    keys.push("flag:sf", "flag:of");
    return;
  }
  if (cond === "le" || cond === "g" || cond === "ng" || cond === "nle" || cond === "gt") {
    keys.push("flag:zf", "flag:sf", "flag:of");
    return;
  }
  // Fail-closed: unknown/unhandled condition requires all arithmetic flags.
  for (let i = 0; i < ALL_ARITH_FLAGS.length; i++) {
    keys.push(ALL_ARITH_FLAGS[i]!);
  }
}

const X64_CALLER_SAVED_GPRS: readonly string[] = [
  "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
];
const ARM64_CALLER_SAVED_GPRS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30",
];

function fail(code: string, offset: number, message: string): VerifyCoreFailure {
  return { ok: false, code, offset, message };
}

function isRetInsn(insn: DecodedInsn): boolean {
  return insn.opClass === "ret" || insn.branchKind === "ret";
}

function isX64CalleeSaved(reg: string): boolean {
  for (let i = 0; i < X64_CALLEE_SAVED.length; i++) {
    if (X64_CALLEE_SAVED[i] === reg) return true;
  }
  return false;
}

function isArm64CalleeSaved(reg: string): boolean {
  for (let i = 0; i < ARM64_CALLEE_SAVED.length; i++) {
    if (ARM64_CALLEE_SAVED[i] === reg) return true;
  }
  return false;
}

/** Normalizes any x86-64 GPR sub-register (`al`/`ah`/`ax`/`eax`/`rax`, `r8b`..`r15`) to its 64-bit name. */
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

/** Normalizes an AArch64 GPR name (`wN` → `xN`, `wsp` → `sp`, `wzr` → `xzr`). */
function normalizeArm64Reg(reg: string): string {
  if (reg === "wsp") return "sp";
  if (reg === "wzr") return "xzr";
  if (reg.startsWith("w") && reg.length >= 2) {
    return "x" + reg.slice(1);
  }
  return reg;
}

function isArm64VecReg(reg: string): boolean {
  return reg.startsWith("v") || reg.startsWith("q") || reg.startsWith("d") || reg.startsWith("s") || reg.startsWith("h") || reg.startsWith("b");
}

function arm64VecIndex(reg: string): number {
  if (!isArm64VecReg(reg)) return -1;
  const n = Number.parseInt(reg.slice(1), 10);
  if (!Number.isInteger(n) || n < 0 || n > 31) return -1;
  return n;
}

/** Maps an AArch64 register name to its callee-saved tracking key (`x19`..`x30`, `v8_lo`..`v15_lo`), or `""`. */
function arm64CalleeSavedKey(raw: string): string {
  const norm = normalizeArm64Reg(raw);
  if (isArm64CalleeSaved(norm)) return norm;
  const vi = arm64VecIndex(norm);
  if (vi >= 8 && vi <= 15) return "v" + String(vi) + "_lo";
  return "";
}

/** Adds all 3 byte-lane keys (`b0`=bits 0..7, `b1`=bits 8..15, `hi`=bits 16..63) for an x86-64 GPR. */
function addX64GprFull(defined: Set<string>, gpr: string): void {
  defined.add(gpr + ":b0");
  defined.add(gpr + ":b1");
  defined.add(gpr + ":hi");
}

function deleteX64GprFull(defined: Set<string>, gpr: string): void {
  defined.delete(gpr + ":b0");
  defined.delete(gpr + ":b1");
  defined.delete(gpr + ":hi");
}

function addX64GprSubWrite(defined: Set<string>, gpr: string, subReg: SubRegKind | null, opWidth: number): void {
  if (subReg === "low8") {
    defined.add(gpr + ":b0");
    return;
  }
  if (subReg === "high8") {
    defined.add(gpr + ":b1");
    return;
  }
  if (subReg === "low16") {
    defined.add(gpr + ":b0");
    defined.add(gpr + ":b1");
    return;
  }
  if (subReg === null && opWidth === 8) {
    defined.add(gpr + ":b0");
    return;
  }
  if (subReg === null && opWidth === 16) {
    defined.add(gpr + ":b0");
    defined.add(gpr + ":b1");
    return;
  }
  // 32-bit writes zero-extend to 64 bits on x86-64; 64-bit writes define all 64 bits.
  addX64GprFull(defined, gpr);
}

function pushX64GprReadKeys(keys: string[], gpr: string, subReg: SubRegKind | null): void {
  if (subReg === "low8") {
    keys.push(gpr + ":b0");
    return;
  }
  if (subReg === "high8") {
    keys.push(gpr + ":b1");
    return;
  }
  if (subReg === "low16") {
    keys.push(gpr + ":b0", gpr + ":b1");
    return;
  }
  keys.push(gpr + ":b0", gpr + ":b1", gpr + ":hi");
}

function x64SubRegForRawName(raw: string): SubRegKind | null {
  if (raw === "ah" || raw === "bh" || raw === "ch" || raw === "dh") return "high8";
  if (
    raw === "al" || raw === "bl" || raw === "cl" || raw === "dl" ||
    raw === "sil" || raw === "dil" || raw === "bpl" || raw === "spl" ||
    (raw.startsWith("r") && raw.endsWith("b"))
  ) {
    return "low8";
  }
  if (
    raw === "ax" || raw === "bx" || raw === "cx" || raw === "dx" ||
    raw === "si" || raw === "di" || raw === "bp" || raw === "sp" ||
    (raw.startsWith("r") && raw.endsWith("w"))
  ) {
    return "low16";
  }
  if (
    raw === "eax" || raw === "ebx" || raw === "ecx" || raw === "edx" ||
    raw === "esi" || raw === "edi" || raw === "ebp" || raw === "esp" ||
    (raw.startsWith("r") && raw.endsWith("d"))
  ) {
    return "low32";
  }
  return null;
}

/** Computes the exact constant change to `stackDepth` (positive = allocates stack, negative = frees stack), or `null` if dynamic/illegal. */
function computeStackDepthDelta(isa: IsaId, insn: DecodedInsn): number | null {
  const spName = isa === "x86_64" ? "rsp" : "sp";
  const writesSp = insn.writesRegs.some((r) => (isa === "x86_64" ? normalizeX64Reg(r) : normalizeArm64Reg(r)) === spName);

  // `pop rsp` loads an arbitrary value into `rsp` from memory; never treat it as a constant stack adjust.
  if (isa === "x86_64" && insn.opClass === "pop" && writesSp) {
    return null;
  }

  if (insn.stackDelta !== 0) {
    // Only trust a non-zero stackDelta for constant SP-adjusting forms (never arbitrary loads into SP).
    if (isa === "x86_64") {
      if (insn.opClass === "push" || insn.opClass === "pop") {
        return -insn.stackDelta;
      }
      return null;
    }
    if (
      insn.opClass === "alu" ||
      insn.opName === "stp" ||
      insn.opName === "ldp" ||
      insn.opName === "str" ||
      insn.opName === "ldr"
    ) {
      return -insn.stackDelta;
    }
    return null;
  }

  if (!writesSp) {
    return 0;
  }

  // On x86-64, `sub rsp, imm` / `add rsp, imm` decode with `stackDelta === 0` and `immediate !== null`.
  if (isa === "x86_64" && insn.opClass === "alu" && insn.dstReg === "rsp" && insn.opWidth === 64 && insn.immediate !== null && insn.srcReg === null) {
    if (insn.opName === "sub") return insn.immediate;
    if (insn.opName === "add") return -insn.immediate;
  }

  // Any other write to rsp/sp (register move, variable add/sub, alignment mask, 32-bit esp write) is dynamic/forbidden.
  return null;
}

function isSelfZeroingIdiom(isa: IsaId, insn: DecodedInsn): boolean {
  if (isa !== "x86_64") return false;
  if (insn.memAccess.length > 0) return false;
  if (insn.dstReg === null || insn.srcReg === null) return false;
  if (
    insn.opName === "xor" ||
    insn.opName === "sub" ||
    insn.opName === "pxor" ||
    insn.opName === "xorps" ||
    insn.opName === "xorpd"
  ) {
    return insn.dstReg === insn.srcReg;
  }
  if (
    (insn.opName === "vpxor" || insn.opName === "vxorps" || insn.opName === "vxorpd" || insn.opName === "vpxord" || insn.opName === "vpxorq") &&
    insn.srcReg2 !== null
  ) {
    return insn.srcReg === insn.srcReg2 && (insn.evexMask === undefined || insn.evexMask === 0);
  }
  return false;
}

const X64_SS_OVERWRITE_OPS: ReadonlySet<string> = new Set([
  "sqrtss", "rsqrtss", "rcpss", "roundss", "cvtsi2ss", "cvtsd2ss",
]);

const X64_SD_OVERWRITE_OPS: ReadonlySet<string> = new Set([
  "sqrtsd", "roundsd", "cvtsi2sd", "cvtss2sd",
]);

const X64_SS_RMW_OR_READ_OPS: ReadonlySet<string> = new Set([
  "addss", "subss", "mulss", "divss", "minss", "maxss", "cmpss",
  "ucomiss", "comiss", "cvtss2si", "cvttss2si",
]);

const X64_SD_RMW_OR_READ_OPS: ReadonlySet<string> = new Set([
  "addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "cmpsd",
  "ucomisd", "comisd", "cvtsd2si", "cvttsd2si",
]);

const X64_XMM_REG_COPY_OPS: ReadonlySet<string> = new Set([
  "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu",
]);

function addX64XmmFull(defined: Set<string>, idx: string): void {
  defined.add("xmm" + idx + ":s0");
  defined.add("xmm" + idx + ":d0");
  defined.add("xmm" + idx);
}

function addX64VectorWrite(
  defined: Set<string>,
  reg: string,
  insn: DecodedInsn,
  prevDefined?: ReadonlySet<string>,
): void {
  if (reg.startsWith("zmm")) {
    const idx = reg.slice(3);
    addX64XmmFull(defined, idx);
    defined.add("ymm" + idx);
    defined.add("zmm" + idx);
    return;
  }
  if (reg.startsWith("ymm")) {
    const idx = reg.slice(3);
    addX64XmmFull(defined, idx);
    defined.add("ymm" + idx);
    return;
  }
  if (reg.startsWith("xmm")) {
    const idx = reg.slice(3);
    const op = insn.opName;
    // Register-to-register XMM copy (`movaps xmm9, xmm10`, etc.) propagates exact lane definedness.
    if (
      X64_XMM_REG_COPY_OPS.has(op) &&
      insn.memAccess.length === 0 &&
      insn.srcReg !== null &&
      insn.srcReg.startsWith("xmm") &&
      prevDefined !== undefined
    ) {
      const src = insn.srcReg;
      const hasS0 = prevDefined.has(src + ":s0");
      const hasD0 = prevDefined.has(src + ":d0");
      const hasFull = prevDefined.has(src);
      if (hasS0) defined.add("xmm" + idx + ":s0");
      else defined.delete("xmm" + idx + ":s0");
      if (hasD0) defined.add("xmm" + idx + ":d0");
      else defined.delete("xmm" + idx + ":d0");
      if (hasFull && hasD0 && hasS0) {
        defined.add("xmm" + idx);
      } else {
        defined.delete("xmm" + idx);
        defined.delete("ymm" + idx);
        defined.delete("zmm" + idx);
      }
      return;
    }
    if (
      X64_SS_OVERWRITE_OPS.has(op) ||
      X64_SS_RMW_OR_READ_OPS.has(op) ||
      (op === "movss" && insn.memAccess.length === 0)
    ) {
      // Legacy SSE scalar-single reg-to-reg updates lane 0 [31:0] without initializing [127:32].
      defined.add("xmm" + idx + ":s0");
      return;
    }
    if (
      X64_SD_OVERWRITE_OPS.has(op) ||
      X64_SD_RMW_OR_READ_OPS.has(op) ||
      (op === "movsd" && insn.memAccess.length === 0)
    ) {
      // Legacy SSE scalar-double reg-to-reg updates [63:0] without initializing [127:64].
      defined.add("xmm" + idx + ":s0");
      defined.add("xmm" + idx + ":d0");
      return;
    }
    addX64XmmFull(defined, idx);
    // VEX/EVEX 128-bit writes zero-extend upper bits of ymm/zmm.
    if (insn.opClass.startsWith("avx") || insn.opClass.startsWith("evex")) {
      defined.add("ymm" + idx);
      defined.add("zmm" + idx);
    }
    return;
  }
  defined.add(reg);
}

function applyPostCallClobbers(isa: IsaId, defined: Set<string>, noreturn: boolean): void {
  deleteAllFlags(defined);
  if (isa === "x86_64") {
    for (let i = 0; i < X64_CALLER_SAVED_GPRS.length; i++) {
      deleteX64GprFull(defined, X64_CALLER_SAVED_GPRS[i]!);
    }
    for (let i = 0; i < 32; i++) {
      const s = String(i);
      defined.delete("xmm" + s + ":s0");
      defined.delete("xmm" + s + ":d0");
      defined.delete("xmm" + s);
      defined.delete("ymm" + s);
      defined.delete("zmm" + s);
    }
    for (let i = 0; i < 8; i++) {
      defined.delete("k" + String(i));
    }
    if (!noreturn) {
      addX64GprFull(defined, "rax");
    }
    return;
  }

  for (let i = 0; i < ARM64_CALLER_SAVED_GPRS.length; i++) {
    defined.delete(ARM64_CALLER_SAVED_GPRS[i]!);
  }
  for (let i = 0; i < 32; i++) {
    const s = String(i);
    if (i >= 8 && i <= 15) {
      // AArch64 ABI preserves lower 64 bits of v8..v15 (d8..d15), clobbers upper 64 bits.
      defined.delete("v" + s + "_hi");
    } else {
      defined.delete("v" + s + "_lo");
      defined.delete("v" + s + "_hi");
    }
  }
  if (!noreturn) {
    defined.add("x0");
  }
}

function initialDefinedRegs(isa: IsaId, isMain: boolean): Set<string> {
  const s = new Set<string>();
  if (isa === "x86_64") {
    addX64GprFull(s, "rsp");
    addX64GprFull(s, "rdi");
    if (!isMain) {
      for (let i = 1; i < X64_ARG_REGS.length; i++) addX64GprFull(s, X64_ARG_REGS[i]!);
      for (let i = 0; i < 8; i++) addX64XmmFull(s, String(i));
    }
    for (let i = 0; i < X64_CALLEE_SAVED.length; i++) addX64GprFull(s, X64_CALLEE_SAVED[i]!);
  } else {
    s.add("sp");
    s.add("x0");
    if (!isMain) {
      for (let i = 1; i < ARM64_ARG_REGS.length; i++) s.add(ARM64_ARG_REGS[i]!);
      for (let i = 0; i < 8; i++) {
        s.add("v" + String(i) + "_lo");
        s.add("v" + String(i) + "_hi");
      }
    }
    for (let i = 0; i < ARM64_CALLEE_SAVED.length; i++) s.add(ARM64_CALLEE_SAVED[i]!);
  }
  return s;
}

function initialPreservedCalleeSaved(isa: IsaId): Set<string> {
  const s = new Set<string>();
  const list = isa === "x86_64" ? X64_CALLEE_SAVED : ARM64_CALLEE_SAVED;
  for (let i = 0; i < list.length; i++) s.add(list[i]!);
  return s;
}

function intersectStrings(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>();
  for (const item of a) {
    if (b.has(item)) out.add(item);
  }
  return out;
}

function intersectSlotMap(a: Map<number, string>, b: Map<number, string>): Map<number, string> {
  const out = new Map<number, string>();
  for (const [k, v] of a) {
    if (b.get(k) === v) out.set(k, v);
  }
  return out;
}

function sameStringSet(a: Set<string>, b: Set<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

function joinBoundMap(
  cur: Map<string, number>,
  inc: Map<string, number>,
  widened: Set<string>,
): Map<string, number> {
  const out = new Map<string, number>();
  for (const [k, curHi] of cur) {
    const incHi = inc.get(k);
    if (incHi === undefined) continue;
    if (incHi <= curHi) {
      out.set(k, curHi);
    } else if (widened.has(k) || incHi > MAX_NONNEG_OFFSET) {
      // Second monotone growth at the same CFG join (loop back-edge) or overflow -> widen to TOP (drop).
      continue;
    } else {
      widened.add(k);
      out.set(k, incHi);
    }
  }
  return out;
}

function sameBoundMap(a: Map<string, number>, b: Map<string, number>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) {
    if (b.get(k) !== v) return false;
  }
  return true;
}

function sameSlotMap(a: Map<number, string>, b: Map<number, string>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) {
    if (b.get(k) !== v) return false;
  }
  return true;
}

/** Extracts read register keys to check against `definedRegs` for one instruction. */
function requiredReadKeys(isa: IsaId, insn: DecodedInsn): string[] {
  if (isSelfZeroingIdiom(isa, insn)) return [];
  const keys: string[] = [];
  const normSrc = insn.srcReg !== null ? normalizeX64Reg(insn.srcReg) : "";
  const normDst = insn.dstReg !== null ? normalizeX64Reg(insn.dstReg) : "";
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const raw = insn.readsRegs[i]!;
    if (isa === "x86_64") {
      if (raw === "rip" || raw === "rsp") continue;
      if (raw.startsWith("xmm")) {
        const op = insn.opName;
        const isDst = insn.dstReg === raw;
        const isSrc = insn.srcReg === raw;
        if (
          isDst &&
          !isSrc &&
          (X64_SS_OVERWRITE_OPS.has(op) ||
            X64_SD_OVERWRITE_OPS.has(op) ||
            ((op === "movss" || op === "movsd") && insn.memAccess.length === 0))
        ) {
          // Scalar lane overwrite (`sqrtss`/`cvtsi2ss`/`movss reg, reg`) with distinct source and
          // destination replaces lane 0 without reading `dst`; when `src === dst` (`movss xmm1, xmm1`,
          // `sqrtss xmm1, xmm1`), we MUST still check the source lane read below!
          continue;
        }
        if (
          X64_XMM_REG_COPY_OPS.has(op) &&
          insn.memAccess.length === 0 &&
          isSrc
        ) {
          // Reg-to-reg XMM copy requires at least lane 0 defined; exact lanes are copied on write.
          keys.push(raw + ":s0");
        } else if (
          X64_SS_RMW_OR_READ_OPS.has(op) ||
          (op === "movss" && (isSrc || !isDst)) ||
          (op === "movd" && (isSrc || !isDst)) ||
          ((op === "sqrtss" || op === "rsqrtss" || op === "rcpss" || op === "roundss" || op === "cvtss2sd") &&
            (isSrc || !isDst))
        ) {
          keys.push(raw + ":s0");
        } else if (
          X64_SD_RMW_OR_READ_OPS.has(op) ||
          (op === "movsd" && (isSrc || !isDst)) ||
          (op === "movq" && (isSrc || !isDst)) ||
          ((op === "sqrtsd" || op === "roundsd" || op === "cvtsd2ss") && (isSrc || !isDst))
        ) {
          keys.push(raw + ":d0");
        } else {
          keys.push(raw);
        }
      } else if (raw.startsWith("ymm") || raw.startsWith("zmm") || raw.startsWith("k")) {
        keys.push(raw);
      } else {
        const gpr = normalizeX64Reg(raw);
        // Memory address base/index registers always read all 64 bits.
        const usedAsMemAddr = insn.memAccess.some(
          (m) => (m.base !== null && normalizeX64Reg(m.base) === gpr) || (m.index !== null && normalizeX64Reg(m.index) === gpr),
        );
        if (usedAsMemAddr) {
          pushX64GprReadKeys(keys, gpr, "full64");
        } else if (insn.shiftCountKind === "reg" && gpr === "rcx" && gpr !== normDst) {
          // Variable shift/rotate count reads only the low 8-bit `cl` register.
          pushX64GprReadKeys(keys, gpr, "low8");
        } else {
          let sub: SubRegKind | null = x64SubRegForRawName(raw);
          if (sub === null && gpr === normSrc && insn.srcSubReg !== null) sub = insn.srcSubReg;
          else if (sub === null && gpr === normDst && insn.dstSubReg !== null) sub = insn.dstSubReg;
          pushX64GprReadKeys(keys, gpr, sub);
        }
      }
    } else {
      const norm = normalizeArm64Reg(raw);
      if (norm === "sp" || norm === "xzr") continue;
      const vi = arm64VecIndex(norm);
      if (vi >= 0) {
        keys.push("v" + String(vi) + "_lo");
        if (insn.opWidth > 64 || insn.srcWidth > 64) {
          keys.push("v" + String(vi) + "_hi");
        }
      } else {
        keys.push(norm);
      }
    }
  }
  if (isa === "x86_64" && insn.evexMask !== undefined && insn.evexMask > 0) {
    keys.push("k" + String(insn.evexMask));
  }
  pushRequiredFlagKeys(isa, insn, keys);
  return keys;
}

type InternalCallEdge = {
  readonly calleeOffset: number;
  readonly depthAtCall: number;
  readonly callSiteOffset: number;
  readonly isTailCall: boolean;
};

type FunctionAnalysis = {
  readonly entryOffset: number;
  readonly localMaxStackBytes: number;
  readonly hasRet: boolean;
  readonly internalCalls: readonly InternalCallEdge[];
};

/**
 * Hard ceiling (`2^40` = 1 TiB) on proven non-negative pointer/index offsets in `verifyCore`.
 * Stays well inside exact IEEE-754 safe integers (`< 2^53`) and `8,388,608×` below `2^63`, so
 * `base + offset + disp + width` can never wrap 64-bit unsigned or signed arithmetic.
 */
const MAX_NONNEG_OFFSET = 0x100_0000_0000;
const DEFAULT_HINT_INT_MAX = 16_777_216;

type FlowState = {
  defined: Set<string>;
  preserved: Set<string>;
  savedSlots: Map<number, string>;
  nonStackPtrMaxOff: Map<string, number>;
  nonStackIntMax: Map<string, number>;
  /** Deepest stack depth (bytes from function entry SP) proved touched by sequential <= 4 KiB probes. */
  probedDepth: number;
};

const X64_NONNEG_64_ALU_OPS: ReadonlySet<string> = new Set([
  "add", "imul", "shl", "shr", "and", "inc",
]);

const X64_INT_32_ALU_OPS: ReadonlySet<string> = new Set([
  "add", "sub", "imul", "shl", "shr", "sar", "rol", "ror", "and", "or", "xor",
  "inc", "dec", "neg", "not", "bswap", "tzcnt", "lzcnt", "popcnt", "bsf", "bsr",
]);

const X64_INT_FROM_VEC_OPS: ReadonlySet<string> = new Set([
  "cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si", "movd", "movmskps", "movmskpd", "pmovmskb",
]);

function boundedNonNeg(val: number): number | null {
  if (!Number.isFinite(val) || val < 0 || val > MAX_NONNEG_OFFSET) return null;
  return val;
}

function zeroExtWidthMax(width: number): number {
  if (width === 8) return 0xff;
  if (width === 16) return 0xffff;
  return 0xffffffff;
}

/**
 * Tracks real non-negative upper-bound intervals for leaf caller pointers (`nonStackPtrMaxOff`)
 * and non-negative integer offsets (`nonStackIntMax`), bounded strictly by `MAX_NONNEG_OFFSET`
 * (`2^40`). Any operation that could be negative, sign-extend, or exceed `MAX_NONNEG_OFFSET`
 * immediately drops the register's provenance so subsequent stores fail closed and invalidate
 * `savedSlots`.
 */
function updateNonStackProvenance(
  isa: IsaId,
  insn: DecodedInsn,
  state: FlowState,
  nextPtrs: Map<string, number>,
  nextInts: Map<string, number>,
): void {
  if (isa !== "x86_64" || (state.nonStackPtrMaxOff.size === 0 && state.nonStackIntMax.size === 0)) {
    return;
  }
  const hasMemRead =
    insn.opName !== "lea" &&
    insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
  const normWrites: string[] = [];
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const raw = insn.writesRegs[i]!;
    if (raw.startsWith("xmm") || raw.startsWith("ymm") || raw.startsWith("zmm") || raw.startsWith("k")) continue;
    const g = normalizeX64Reg(raw);
    if (g !== "rsp") normWrites.push(g);
  }
  if (normWrites.length === 0) return;

  // On x86-64, ONLY 32-bit writes (`opWidth === 32`) hardware-zero-extend bits [63:32] and
  // 64-bit writes (`opWidth === 64`) replace all 64 bits. Any 8-bit or 16-bit partial-register
  // write (`mov al, 0`, `mov ax, 0`, `mov al, [mem]`, `setcc al`, `movzx ax, ...`, `xor al, al`,
  // `div bl`, etc.) leaves upper bits unchanged (which could be negative!), so drop provenance.
  const isPartialSubWrite =
    (insn.opWidth !== 32 && insn.opWidth !== 64) ||
    insn.dstSubReg === "low8" ||
    insn.dstSubReg === "high8" ||
    insn.dstSubReg === "low16";
  if (isPartialSubWrite) {
    for (let i = 0; i < normWrites.length; i++) {
      const w = normWrites[i]!;
      nextPtrs.delete(w);
      nextInts.delete(w);
    }
    return;
  }

  // Unsigned 32-bit `div` / `mul` over bounded non-negative ints zero-extends to [0, 2^32 - 1].
  if (!hasMemRead && (insn.opName === "div" || insn.opName === "mul")) {
    let allInts = true;
    for (let i = 0; i < insn.readsRegs.length; i++) {
      const g = normalizeX64Reg(insn.readsRegs[i]!);
      const hi = g === "rsp" ? undefined : state.nonStackIntMax.get(g);
      if (hi === undefined) {
        allInts = false;
        break;
      }
    }
    for (let i = 0; i < normWrites.length; i++) {
      const w = normWrites[i]!;
      nextPtrs.delete(w);
      if (allInts && insn.opWidth === 32) {
        nextInts.set(w, 0xffffffff);
      } else {
        nextInts.delete(w);
      }
    }
    return;
  }

  if (normWrites.length !== 1) {
    for (let i = 0; i < normWrites.length; i++) {
      nextPtrs.delete(normWrites[i]!);
      nextInts.delete(normWrites[i]!);
    }
    return;
  }
  const dst = normWrites[0]!;

  // Zero-extending 32-bit loads (`mov r32, [mem]`) and 32/64-bit `movzx` produce [0, 2^srcWidth - 1].
  // 64-bit loads and sign-extending loads (`movsx`/`movsxd`) fail closed!
  if (hasMemRead) {
    nextPtrs.delete(dst);
    const isZeroExtLoad =
      insn.opName !== "movsx" &&
      insn.opName !== "movsxd" &&
      (insn.opName === "movzx" || insn.opWidth === 32);
    if (isZeroExtLoad) {
      const loadWidth = insn.opName === "movzx" && insn.srcWidth > 0 ? insn.srcWidth : 32;
      nextInts.set(dst, zeroExtWidthMax(loadWidth));
    } else {
      nextInts.delete(dst);
    }
    return;
  }

  if (X64_INT_FROM_VEC_OPS.has(insn.opName)) {
    nextPtrs.delete(dst);
    if (insn.opWidth === 32) {
      nextInts.set(dst, 0xffffffff);
    } else {
      nextInts.delete(dst);
    }
    return;
  }

  if (insn.opClass === "cmovcc" && insn.srcReg !== null) {
    const src = normalizeX64Reg(insn.srcReg);
    const dstPtrHi = state.nonStackPtrMaxOff.get(dst);
    const srcPtrHi = state.nonStackPtrMaxOff.get(src);
    const dstIntHi = state.nonStackIntMax.get(dst);
    const srcIntHi = state.nonStackIntMax.get(src);
    if (insn.opWidth === 64 && dstPtrHi !== undefined && srcPtrHi !== undefined) {
      nextPtrs.set(dst, Math.max(dstPtrHi, srcPtrHi));
      nextInts.delete(dst);
    } else if (insn.opWidth === 32) {
      nextPtrs.delete(dst);
      nextInts.set(dst, 0xffffffff);
    } else if (dstIntHi !== undefined && srcIntHi !== undefined) {
      nextPtrs.delete(dst);
      nextInts.set(dst, Math.max(dstIntHi, srcIntHi));
    } else {
      nextPtrs.delete(dst);
      nextInts.delete(dst);
    }
    return;
  }

  if (isSelfZeroingIdiom(isa, insn)) {
    nextPtrs.delete(dst);
    nextInts.set(dst, 0);
    return;
  }

  // Pure immediate load (`mov dst, imm`): exact constant bound (32-bit zero-extends; 64-bit must be >= 0).
  if (insn.opName === "mov" && insn.srcReg === null && insn.immediate !== null && insn.memAccess.length === 0) {
    nextPtrs.delete(dst);
    if (insn.opWidth === 32) {
      const u32 = insn.immediate >>> 0;
      nextInts.set(dst, u32);
    } else {
      const b = boundedNonNeg(insn.immediate);
      if (b !== null) nextInts.set(dst, b);
      else nextInts.delete(dst);
    }
    return;
  }

  // Pure register move (`mov` / `movzx`; NEVER sign-extending `movsx`/`movsxd`).
  if ((insn.opName === "mov" || insn.opName === "movzx") && insn.srcReg !== null && insn.memAccess.length === 0) {
    const src = normalizeX64Reg(insn.srcReg);
    if (src === "rsp") {
      nextPtrs.delete(dst);
      nextInts.delete(dst);
    } else if (insn.opName === "mov" && insn.opWidth === 64 && state.nonStackPtrMaxOff.has(src)) {
      nextPtrs.set(dst, state.nonStackPtrMaxOff.get(src)!);
      nextInts.delete(dst);
    } else if (insn.opName === "movzx") {
      nextPtrs.delete(dst);
      const srcHi = state.nonStackIntMax.get(src);
      const cap = zeroExtWidthMax(insn.srcWidth > 0 ? insn.srcWidth : 32);
      nextInts.set(dst, srcHi !== undefined ? Math.min(srcHi, cap) : cap);
    } else if (insn.opWidth === 32) {
      nextPtrs.delete(dst);
      const srcHi = state.nonStackIntMax.get(src);
      nextInts.set(dst, srcHi !== undefined ? Math.min(srcHi, 0xffffffff) : 0xffffffff);
    } else if (state.nonStackIntMax.has(src)) {
      nextPtrs.delete(dst);
      nextInts.set(dst, state.nonStackIntMax.get(src)!);
    } else {
      nextPtrs.delete(dst);
      nextInts.delete(dst);
    }
    return;
  }

  // Address arithmetic (`lea dst, [base + index*scale + disp]`): exact upper-bound calculation!
  if (insn.opName === "lea" && insn.memAccess.length === 1) {
    const ma = insn.memAccess[0]!;
    const base = ma.base !== null ? normalizeX64Reg(ma.base) : null;
    const idx = ma.index !== null ? normalizeX64Reg(ma.index) : null;
    if (base === "rsp" || idx === "rsp") {
      nextPtrs.delete(dst);
      nextInts.delete(dst);
    } else if (insn.opWidth === 32) {
      nextPtrs.delete(dst);
      nextInts.set(dst, 0xffffffff);
    } else if (insn.opWidth === 64 && ma.disp >= 0 && ma.indexSigned32 !== true) {
      const idxHi = idx === null ? 0 : state.nonStackIntMax.get(idx);
      const basePtrHi = base !== null ? state.nonStackPtrMaxOff.get(base) : undefined;
      const baseIntHi = base === null ? 0 : state.nonStackIntMax.get(base);
      if (basePtrHi !== undefined && idxHi !== undefined) {
        const nextOff = boundedNonNeg(basePtrHi + idxHi * ma.scale + ma.disp);
        if (nextOff !== null) {
          nextPtrs.set(dst, nextOff);
          nextInts.delete(dst);
        } else {
          nextPtrs.delete(dst);
          nextInts.delete(dst);
        }
      } else if (baseIntHi !== undefined && idxHi !== undefined) {
        const nextVal = boundedNonNeg(baseIntHi + idxHi * ma.scale + ma.disp);
        nextPtrs.delete(dst);
        if (nextVal !== null) nextInts.set(dst, nextVal);
        else nextInts.delete(dst);
      } else {
        nextPtrs.delete(dst);
        nextInts.delete(dst);
      }
    } else {
      nextPtrs.delete(dst);
      nextInts.delete(dst);
    }
    return;
  }

  // Integer ALU: 32-bit ops hardware-clamp to [0, 2^32 - 1]; 64-bit ops compute exact bounded intervals!
  if (insn.memAccess.length === 0) {
    for (let i = 0; i < insn.readsRegs.length; i++) {
      if (normalizeX64Reg(insn.readsRegs[i]!) === "rsp") {
        nextPtrs.delete(dst);
        nextInts.delete(dst);
        return;
      }
    }
    if (insn.opWidth === 32 && X64_INT_32_ALU_OPS.has(insn.opName)) {
      nextPtrs.delete(dst);
      nextInts.set(dst, 0xffffffff);
      return;
    }
    if (insn.opWidth === 64 && X64_NONNEG_64_ALU_OPS.has(insn.opName)) {
      const dstPtrHi = state.nonStackPtrMaxOff.get(dst);
      const dstIntHi = state.nonStackIntMax.get(dst);
      const srcNorm = insn.srcReg !== null ? normalizeX64Reg(insn.srcReg) : null;
      const srcIntHi = srcNorm !== null ? state.nonStackIntMax.get(srcNorm) : undefined;
      const hasBothSrcAndImm = srcNorm !== null && insn.immediate !== null;

      // Three-operand `imul dst, src, imm`: uses sign-extended `imm` and `src` (never old `dst`).
      // Negative immediates or products exceeding `MAX_NONNEG_OFFSET` drop provenance immediately.
      if (insn.opName === "imul") {
        nextPtrs.delete(dst);
        let computed: number | null = null;
        if (hasBothSrcAndImm) {
          if (srcIntHi !== undefined && insn.immediate !== null && insn.immediate >= 0) {
            computed = boundedNonNeg(srcIntHi * insn.immediate);
          }
        } else if (srcNorm !== null) {
          if (dstIntHi !== undefined && srcIntHi !== undefined) {
            computed = boundedNonNeg(dstIntHi * srcIntHi);
          }
        } else if (insn.immediate !== null && insn.immediate >= 0 && dstIntHi !== undefined) {
          computed = boundedNonNeg(dstIntHi * insn.immediate);
        }
        if (computed !== null) nextInts.set(dst, computed);
        else nextInts.delete(dst);
        return;
      }

      const rhsHi: number | undefined = hasBothSrcAndImm
        ? undefined
        : srcNorm !== null
          ? srcIntHi
          : insn.immediate !== null && insn.immediate >= 0
            ? insn.immediate
            : undefined;

      // Forward pointer advance: `add ptr, non_neg_imm` or `add ptr, bounded_non_neg_int` (NEVER `sub`!).
      if (insn.opName === "add" && !hasBothSrcAndImm && dstPtrHi !== undefined && rhsHi !== undefined) {
        const nextOff = boundedNonNeg(dstPtrHi + rhsHi);
        nextInts.delete(dst);
        if (nextOff !== null) nextPtrs.set(dst, nextOff);
        else nextPtrs.delete(dst);
        return;
      }

      if (dstIntHi !== undefined && !hasBothSrcAndImm) {
        nextPtrs.delete(dst);
        let computed: number | null = null;
        if (insn.opName === "inc") {
          computed = boundedNonNeg(dstIntHi + 1);
        } else if (insn.opName === "add" && rhsHi !== undefined) {
          computed = boundedNonNeg(dstIntHi + rhsHi);
        } else if (insn.opName === "shl") {
          if (srcNorm === null && insn.shiftCountKind === "imm" && insn.immediate !== null) {
            const masked = (insn.immediate >>> 0) & 63;
            if (masked === 0) {
              computed = dstIntHi;
            } else if (masked <= 5) {
              computed = boundedNonNeg(dstIntHi * (1 << masked));
            }
          }
        } else if (insn.opName === "shr") {
          if (srcNorm === null && insn.shiftCountKind === "imm" && insn.immediate !== null) {
            const masked = (insn.immediate >>> 0) & 63;
            if (masked === 0) {
              computed = dstIntHi;
            } else if (masked >= 53) {
              computed = 0;
            } else {
              computed = boundedNonNeg(Math.floor(dstIntHi / Math.pow(2, masked)));
            }
          } else {
            // Unknown/variable shift count may mask to 0 at runtime -> identity (no bound reduction).
            computed = dstIntHi;
          }
        } else if (insn.opName === "and" && rhsHi !== undefined) {
          computed = boundedNonNeg(Math.min(dstIntHi, rhsHi));
        }
        if (computed !== null) nextInts.set(dst, computed);
        else nextInts.delete(dst);
        return;
      }
    }
  }

  // Anything else (`sub` on pointers, negative immediates, sign extensions, overflow, etc.): fail closed.
  nextPtrs.delete(dst);
  nextInts.delete(dst);
}

/**
 * Verifies a portable core (`arch-x86_64` or `arch-aarch64`) against Phase 2 `verify-core`
 * CFG, ABI, clobber, host-slot, and stack-ceiling invariants.
 */
export function verifyCore(opts: VerifyCoreOptions): VerifyCoreResult {
  const isa = opts.isa;
  const bytes = opts.bytes;
  if (bytes.length === 0) {
    return fail("core-empty", 0, "portable core byte stream must not be empty");
  }
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      return fail(
        "core-invalid-byte",
        i,
        `portable core byte at offset 0x${i.toString(16)} is not an integer in 0..255`,
      );
    }
  }

  const maxAllowedStack = opts.maxStackBytes ?? MAX_PORTABLE_STACK_BYTES;
  if (
    !Number.isInteger(maxAllowedStack) ||
    maxAllowedStack < 0 ||
    maxAllowedStack > MAX_PROBED_PORTABLE_STACK_BYTES
  ) {
    return fail(
      "core-stack-ceiling-invalid",
      0,
      `maxStackBytes must be an integer in [0, ${String(MAX_PROBED_PORTABLE_STACK_BYTES)}]`,
    );
  }
  const enforceStackProbes =
    opts.requireStackProbe === true || maxAllowedStack > MAX_PORTABLE_STACK_BYTES;

  const cpuRes = resolvePortableCpuLevel(isa, opts.cpuLevel);
  if (!cpuRes.ok) {
    return fail(cpuRes.code, 0, cpuRes.message);
  }
  const declaredPortableLevel = cpuRes.portableLevel;
  const declaredPolicyLevel = cpuRes.policyLevel;
  const declaredPolicyRank = cpuLevelRank(declaredPolicyLevel);

  const activeSlotCount = activeSlotCountForProfiles(opts.activeProfiles);
  const slotResolution =
    opts.activeProfiles !== undefined && opts.activeProfiles.length > 0
      ? resolveHostSlotsWithProfiles(opts.allowedHostSlots, opts.activeProfiles)
      : resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotResolution.ok) {
    return fail(slotResolution.code, 0, slotResolution.message);
  }
  const allowedSlotByIndex = new Map<number, HostSlotSpec>();
  for (let i = 0; i < slotResolution.slots.length; i++) {
    const s = slotResolution.slots[i]!;
    allowedSlotByIndex.set(s.index, s);
  }

  const deferCalleeSpill = opts.deferCalleeSpillCheck === true && opts.entryMode !== "leaf";

  // Validate any declared placed catalog ranges (sorted, non-overlapping, inside [1, bytes.length]).
  const placedRanges: PlacedCoreRange[] = [];
  const placedByEntry = new Map<number, PlacedCoreRange>();
  if (opts.placedRanges !== undefined && opts.placedRanges.length > 0) {
    const sorted = opts.placedRanges.slice().sort((a, b) => a.rangeStart - b.rangeStart);
    let prevEnd = 0;
    for (let pi = 0; pi < sorted.length; pi++) {
      const r = sorted[pi]!;
      if (
        !Number.isInteger(r.rangeStart) ||
        !Number.isInteger(r.rangeEnd) ||
        !Number.isInteger(r.entryOffset) ||
        !Number.isInteger(r.stackBytes) ||
        r.rangeStart <= 0 ||
        r.rangeEnd <= r.rangeStart ||
        r.rangeEnd > bytes.length ||
        r.entryOffset !== r.rangeStart ||
        r.rangeStart < prevEnd ||
        r.stackBytes < 0 ||
        r.stackBytes > maxAllowedStack
      ) {
        return fail(
          "core-invalid-placed-range",
          Math.max(0, r.rangeStart),
          `invalid or overlapping placed range [0x${r.rangeStart.toString(16)}, 0x${r.rangeEnd.toString(16)})`,
        );
      }
      prevEnd = r.rangeEnd;
      placedRanges.push(r);
      placedByEntry.set(r.entryOffset, r);
    }
  }

  const findPlacedContaining = (offset: number): PlacedCoreRange | null => {
    for (let pi = 0; pi < placedRanges.length; pi++) {
      const r = placedRanges[pi]!;
      if (offset >= r.rangeStart && offset < r.rangeEnd) return r;
    }
    return null;
  };

  const maxInsns = opts.maxInsns ?? MAX_PORTABLE_CORE_INSNS;
  if (!Number.isInteger(maxInsns) || maxInsns <= 0 || maxInsns > MAX_PORTABLE_CORE_INSNS) {
    return fail(
      "core-invalid-insn-budget",
      0,
      `maxInsns must be an integer in [1, ${String(MAX_PORTABLE_CORE_INSNS)}]`,
    );
  }

  // Decode authored byte segments (skipping verified placed catalog ranges when present)
  // under a strict cumulative decoded-instruction budget so hostile multi-MiB cores fail closed early.
  const authoredSegments: Array<{ readonly start: number; readonly end: number; readonly slice: readonly number[] }> = [];
  const insns: DecodedInsn[] = [];
  if (placedRanges.length === 0) {
    if (minPossibleInsnCount(isa, bytes.length) > maxInsns) {
      return fail(
        "instruction-budget-exceeded",
        0,
        `authored core (${String(bytes.length)} B) exceeds ${String(maxInsns)}-instruction verification budget`,
      );
    }
    authoredSegments.push({ start: 0, end: bytes.length, slice: bytes });
    const decoded = isa === "x86_64" ? decodeLeaf(bytes, maxInsns) : decodeArm64Leaf(bytes, maxInsns);
    if (!decoded.ok) {
      return fail(decoded.code, decoded.offset, decoded.message);
    }
    for (let i = 0; i < decoded.insns.length; i++) {
      insns.push(decoded.insns[i]!);
    }
  } else {
    let remainingInsns = maxInsns;
    let cursor = 0;
    for (let pi = 0; pi <= placedRanges.length; pi++) {
      const segEnd = pi < placedRanges.length ? placedRanges[pi]!.rangeStart : bytes.length;
      if (segEnd > cursor) {
        const segLen = segEnd - cursor;
        if (remainingInsns <= 0 || minPossibleInsnCount(isa, segLen) > remainingInsns) {
          return fail(
            "instruction-budget-exceeded",
            cursor,
            `authored core segments exceed ${String(maxInsns)}-instruction verification budget`,
          );
        }
        const slice = bytes.slice(cursor, segEnd);
        authoredSegments.push({ start: cursor, end: segEnd, slice });
        const decoded = isa === "x86_64" ? decodeLeaf(slice, remainingInsns) : decodeArm64Leaf(slice, remainingInsns);
        if (!decoded.ok) {
          return fail(decoded.code, cursor + decoded.offset, decoded.message);
        }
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
      if (pi < placedRanges.length) {
        cursor = placedRanges[pi]!.rangeEnd;
      }
    }
  }
  if (insns.length === 0) {
    return fail("core-empty", 0, "decoded portable core contains zero instructions");
  }
  for (let i = 0; i < insns.length; i++) {
    if (insns[i]!.segPrefix !== undefined) {
      return fail(
        "core-segment-prefix",
        insns[i]!.offset,
        `segment-prefixed instruction (${insns[i]!.segPrefix}:) is forbidden in portable core`,
      );
    }
  }

  const indexByOffset = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexByOffset.set(insns[i]!.offset, i);
  }

  // Pass 1: Instruction-level portable floor + branch/call target validation.
  const calledSlotNames = new Set<string>();
  const internalEntrySet = new Set<number>([0]);
  const indirectJmpIndices: number[] = [];
  const stackDeltas: number[] = new Array(insns.length).fill(0);

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;

    if (insn.opClass === "syscall" || insn.opName === "syscall" || insn.opName === "svc") {
      return fail(
        "core-raw-syscall-forbidden",
        insn.offset,
        `raw ${insn.opName} at 0x${insn.offset.toString(16)} is forbidden in portable cores; call a host-abi slot instead`,
      );
    }

    if (isa === "x86_64") {
      const formEntry = lookupX64FormPolicy(insn);
      if (
        (insn.lockPrefix === true || insn.opClass === "atomic") &&
        formEntry !== null &&
        formEntry.verifyProfileMin === null
      ) {
        return fail(
          "core-atomic-forbidden",
          insn.offset,
          `atomic instruction '${insn.opName}' at 0x${insn.offset.toString(16)} is disallowed in portable cores`,
        );
      }
      const reqLevel: CpuLevel =
        formEntry !== null
          ? formEntry.requiredCpuLevel
          : insn.opClass.startsWith("evex_") || insn.opClass === "kmask"
            ? "x86-64-v4"
            : insn.opClass.startsWith("avx_") || insn.opClass === "bmi"
              ? "x86-64-v3"
              : "x86-64-v1";
      if (cpuLevelRank(reqLevel) > declaredPolicyRank) {
        return fail(
          "core-cpu-level-exceeded",
          insn.offset,
          `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} requires ${reqLevel} (exceeds declared cpu_level ${declaredPortableLevel})`,
        );
      }
      if (formEntry !== null && formEntry.requiredCpuFeatures !== undefined && formEntry.requiredCpuFeatures.length > 0) {
        return fail(
          "core-cpu-feature-disallowed",
          insn.offset,
          `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} requires optional CPU feature(s) [${formEntry.requiredCpuFeatures.join(", ")}] disallowed at ${declaredPortableLevel}`,
        );
      }
    } else {
      const formEntry = lookupArm64FormPolicy(insn);
      if (
        (insn.opClass === "atomic" || insn.opClass === "barrier") &&
        formEntry !== null &&
        formEntry.verifyProfileMin === null
      ) {
        return fail(
          "core-atomic-forbidden",
          insn.offset,
          `atomic/barrier instruction '${insn.opName}' at 0x${insn.offset.toString(16)} is disallowed in portable cores`,
        );
      }
      if (formEntry !== null && formEntry.requiredCpuFeatures !== undefined && formEntry.requiredCpuFeatures.length > 0) {
        const disallowedFeats: string[] = [];
        for (let fi = 0; fi < formEntry.requiredCpuFeatures.length; fi++) {
          const feat = formEntry.requiredCpuFeatures[fi]!;
          if (declaredPortableLevel === "armv8.2-a" && (feat === "hwcap_asimddp" || feat === "hwcap_crc32")) {
            continue;
          }
          disallowedFeats.push(feat);
        }
        if (disallowedFeats.length > 0) {
          return fail(
            "core-cpu-feature-disallowed",
            insn.offset,
            `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} requires optional AArch64 feature(s) [${disallowedFeats.join(", ")}] disallowed at ${declaredPortableLevel}`,
          );
        }
      }
    }

    if (isa === "x86_64" && maySetDirectionFlagInsn(insn)) {
      return fail(
        "core-df-forbidden",
        insn.offset,
        `${insn.opName} at 0x${insn.offset.toString(16)} is forbidden; portable cores must preserve DF=0`,
      );
    }

    if (isa === "aarch64") {
      for (let r = 0; r < insn.readsRegs.length; r++) {
        const reg = normalizeArm64Reg(insn.readsRegs[r]!);
        if (reg === "x18") {
          return fail("core-platform-reg-forbidden", insn.offset, `reading platform register x18/w18 at 0x${insn.offset.toString(16)} is forbidden`);
        }
      }
      for (let r = 0; r < insn.writesRegs.length; r++) {
        const reg = normalizeArm64Reg(insn.writesRegs[r]!);
        if (reg === "x18") {
          return fail("core-platform-reg-forbidden", insn.offset, `writing platform register x18/w18 at 0x${insn.offset.toString(16)} is forbidden`);
        }
      }
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        if ((ma.base !== null && normalizeArm64Reg(ma.base) === "x18") || (ma.index !== null && normalizeArm64Reg(ma.index) === "x18")) {
          return fail("core-platform-reg-forbidden", insn.offset, `addressing via platform register x18/w18 at 0x${insn.offset.toString(16)} is forbidden`);
        }
      }
    }

    if (isa === "x86_64" && insn.opClass !== "push") {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        if (ma.base === "rsp" && ma.disp < 0) {
          return fail(
            "core-red-zone-forbidden",
            insn.offset,
            `below-SP red-zone memory access [rsp${String(ma.disp)}] at 0x${insn.offset.toString(16)} is forbidden in portable cores`,
          );
        }
      }
    }

    const delta = computeStackDepthDelta(isa, insn);
    if (delta === null) {
      return fail(
        "core-dynamic-stack-forbidden",
        insn.offset,
        `dynamic or non-constant stack pointer modification '${insn.opName}' at 0x${insn.offset.toString(16)} is forbidden`,
      );
    }
    stackDeltas[i] = delta;

    // On AArch64, `ret Xn` with any register other than `x30` is an indirect branch.
    if (isa === "aarch64" && isRetInsn(insn)) {
      const targetReg = insn.readsRegs.length === 1 ? normalizeArm64Reg(insn.readsRegs[0]!) : "";
      if (targetReg !== "x30") {
        return fail(
          "core-indirect-branch-forbidden",
          insn.offset,
          `ret ${targetReg.length > 0 ? targetReg : "(non-x30)"} at 0x${insn.offset.toString(16)} is an indirect branch; only ret x30 is allowed`,
        );
      }
    }

    if (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") {
      if (insn.branchTarget === null) {
        if (insn.branchKind === "jmp" && insn.opClass === "jmp_indirect") {
          indirectJmpIndices.push(i);
          continue;
        }
        return fail(
          "core-indirect-branch-forbidden",
          insn.offset,
          `indirect ${insn.branchKind} at 0x${insn.offset.toString(16)} is forbidden in portable cores`,
        );
      }
      const target = insn.branchTarget;
      if (target < 0) {
        if (insn.branchKind !== "call") {
          return fail(
            "core-host-slot-must-call",
            insn.offset,
            `${insn.branchKind} to negative host-table offset ${String(target)} at 0x${insn.offset.toString(16)} is forbidden; use direct call/bl`,
          );
        }
        const slotIdx = slotIndexFromOffset(target);
        if (slotIdx < 0) {
          return fail(
            "core-branch-out-of-range",
            insn.offset,
            `call target ${String(target)} at 0x${insn.offset.toString(16)} does not align to any host trampoline slot`,
          );
        }
        if (slotIdx >= activeSlotCount) {
          return fail(
            "core-reserved-host-slot",
            insn.offset,
            `call to reserved host slot ${String(slotIdx)} (offset ${String(target)}) at 0x${insn.offset.toString(16)} is forbidden`,
          );
        }
        const allowedSpec = allowedSlotByIndex.get(slotIdx);
        if (allowedSpec === undefined) {
          return fail(
            "core-disallowed-host-slot",
            insn.offset,
            `call to undeclared host slot ${String(slotIdx)} at 0x${insn.offset.toString(16)} is not in allowed_host_slots`,
          );
        }
        calledSlotNames.add(allowedSpec.name);
      } else {
        if (target >= bytes.length) {
          return fail(
            "core-branch-out-of-range",
            insn.offset,
            `${insn.branchKind} target 0x${target.toString(16)} at 0x${insn.offset.toString(16)} is outside core [0, 0x${bytes.length.toString(16)})`,
          );
        }
        const hitPlaced = findPlacedContaining(target);
        if (hitPlaced !== null) {
          if (insn.branchKind !== "call" || target !== hitPlaced.entryOffset) {
            return fail(
              "core-branch-into-placed-interior",
              insn.offset,
              `${insn.branchKind} target 0x${target.toString(16)} at 0x${insn.offset.toString(16)} must be a direct call to placed entry 0x${hitPlaced.entryOffset.toString(16)}`,
            );
          }
          // Valid direct call to verified placed catalog entry (do not add to authored internalEntrySet).
        } else {
          if (!indexByOffset.has(target)) {
            return fail(
              "core-branch-mid-insn",
              insn.offset,
              `${insn.branchKind} target 0x${target.toString(16)} at 0x${insn.offset.toString(16)} lands mid-instruction`,
            );
          }
          if (insn.branchKind === "call") {
            internalEntrySet.add(target);
          }
        }
      }
    }
  }

  // Lockstep raw-byte CPU feature scan over authored segments (belt-and-suspenders alongside per-form policy table).
  for (let si = 0; si < authoredSegments.length; si++) {
    const seg = authoredSegments[si]!;
    if (isa === "x86_64") {
      const x64Scan = scanX64RequiredIsaBytes(seg.slice, false);
      if (x64Scan.ok) {
        if (cpuLevelRank(x64Scan.level) > declaredPolicyRank) {
          return fail(
            "core-cpu-level-exceeded",
            seg.start,
            `byte stream requires ${x64Scan.level} (exceeds declared cpu_level ${declaredPortableLevel})`,
          );
        }
        const allowedFeatMask = x64LevelToFeatureMask(declaredPolicyLevel);
        const extraFeats = (x64Scan.featuresMask & ~allowedFeatMask) >>> 0;
        if (extraFeats !== 0) {
          return fail(
            "core-cpu-feature-disallowed",
            seg.start,
            `byte stream requires optional x86-64 hardware feature mask 0x${extraFeats.toString(16)} disallowed at ${declaredPortableLevel}`,
          );
        }
      }
    } else {
      const armScan = scanArm64RequiredFeatures(seg.slice, true);
      if (!armScan.ok) {
        return fail("core-cpu-feature-disallowed", seg.start + armScan.offset, armScan.message);
      }
      const allowedArmFeats =
        declaredPortableLevel === "armv8.2-a" ? (ARM64_FEAT_CRC32 | ARM64_FEAT_DOTPROD) >>> 0 : 0;
      const extraArmFeats = (armScan.featuresMask & ~allowedArmFeats) >>> 0;
      if (extraArmFeats !== 0) {
        return fail(
          "core-cpu-feature-disallowed",
          seg.start,
          `byte stream requires optional AArch64 HWCAP feature mask 0x${extraArmFeats.toString(16)} disallowed at ${declaredPortableLevel}`,
        );
      }
    }
  }

  const entryOffsets = Array.from(internalEntrySet).sort((a, b) => a - b);

  // Pass 1b: Self-contained constant read-only jump-table certification (`certifyJumpTablesSelfContained`).
  // Every indirect jump (`jmp_indirect`) must be certified against immutable `.rodata` bytes under PIE rules
  // (forbidding `abs64`, requiring intra-function bounds and dominating index checks); otherwise fail closed.
  const certifiedJumpTargets = new Map<number, readonly number[]>();
  const certifiedJumpLoadOffsets = new Set<number>();
  if (indirectJmpIndices.length > 0) {
    const rodataBytes = opts.rodataBytes;
    if (rodataBytes === undefined || rodataBytes.length === 0) {
      const firstInd = insns[indirectJmpIndices[0]!]!;
      return fail(
        "core-indirect-branch-forbidden",
        firstInd.offset,
        `indirect jmp at 0x${firstInd.offset.toString(16)} requires immutable rodataBytes for jump-table certification`,
      );
    }
    const resolvedLayout = opts.layout !== undefined ? resolvePortableLayout(opts.layout) : null;
    if (resolvedLayout !== null && !resolvedLayout.ok) {
      return fail(resolvedLayout.code, 0, resolvedLayout.message);
    }
    const isAppV1 = hasAppV1Profile(opts.activeProfiles);
    const CORE_BASE_VA = 0x4000;
    const rodataOffsetFromCore =
      opts.rodataOffsetFromCore !== undefined
        ? opts.rodataOffsetFromCore
        : resolvedLayout !== null
          ? resolvedLayout.rodataOffsetFromCore
          : isAppV1
            ? XPLAT_GUI_V1_LAYOUT.rodataOffsetFromCore
            : XPLAT_112K_LAYOUT.rodataOffset - CORE_BASE_VA;
    const rodataBaseVa = CORE_BASE_VA + rodataOffsetFromCore;

    // Partition core byte ranges by function entry / placed range boundaries so each function
    // containing an indirect jump is certified self-contained via `certifyJumpTablesSelfContained`.
    const boundarySet = new Set<number>([bytes.length]);
    for (let i = 0; i < entryOffsets.length; i++) boundarySet.add(entryOffsets[i]!);
    for (let i = 0; i < placedRanges.length; i++) boundarySet.add(placedRanges[i]!.rangeStart);
    const boundaries = Array.from(boundarySet).sort((a, b) => a - b);

    const baseProfile: LeafProfile = isa === "x86_64" ? MODULE_PROFILE : MODULE_ARM64_PROFILE;
    const jtProfile: LeafProfile = {
      ...baseProfile,
      maxLeafBytes: Math.max(baseProfile.maxLeafBytes, bytes.length),
      maxStackBytes: Math.max(baseProfile.maxStackBytes, maxAllowedStack),
      maxFrameBytes: Math.max(baseProfile.maxFrameBytes ?? 4096, maxAllowedStack),
    };

    const funcsWithIndirect = new Set<number>();
    for (let k = 0; k < indirectJmpIndices.length; k++) {
      const jmpOff = insns[indirectJmpIndices[k]!]!.offset;
      let ownerEntry = 0;
      for (let ei = 0; ei < entryOffsets.length; ei++) {
        const eo = entryOffsets[ei]!;
        if (eo <= jmpOff) ownerEntry = eo;
        else break;
      }
      funcsWithIndirect.add(ownerEntry);
    }

    for (const funcStart of funcsWithIndirect) {
      let funcEnd = bytes.length;
      for (let bi = 0; bi < boundaries.length; bi++) {
        const b = boundaries[bi]!;
        if (b > funcStart) {
          funcEnd = b;
          break;
        }
      }
      // Reject any direct cross-function branch (`jmp`/`jcc`) from outside `[funcStart, funcEnd)`
      // targeting an interior offset `(funcStart, funcEnd)`: jump-table certification proves the
      // dominating index guard from `funcStart`, so an external jump landing past the guard would
      // bypass certification.
      for (let ii = 0; ii < insns.length; ii++) {
        const di = insns[ii]!;
        if (di.offset >= funcStart && di.offset < funcEnd) continue;
        if ((di.branchKind === "jmp" || di.branchKind === "jcc") && di.branchTarget !== null) {
          if (di.branchTarget > funcStart && di.branchTarget < funcEnd) {
            return fail(
              "core-indirect-branch-forbidden",
              di.offset,
              `cross-function ${di.branchKind} at 0x${di.offset.toString(16)} into interior 0x${di.branchTarget.toString(16)} of jump-table-certified function [0x${funcStart.toString(16)}, 0x${funcEnd.toString(16)}) is forbidden`,
            );
          }
        }
      }
      const sliceInsns: DecodedInsn[] = [];
      const noreturnCallOffsets = new Set<number>();
      const tailCallOffsets = new Set<number>();
      for (let ii = 0; ii < insns.length; ii++) {
        const di = insns[ii]!;
        if (di.offset < funcStart || di.offset >= funcEnd) continue;
        const relOff = di.offset - funcStart;
        if (di.branchKind === "call" && di.branchTarget !== null && di.branchTarget < 0) {
          const slotIdx = slotIndexFromOffset(di.branchTarget);
          const spec = allowedSlotByIndex.get(slotIdx);
          if (spec !== undefined && spec.noreturn) {
            noreturnCallOffsets.add(relOff);
          }
        }
        if (
          di.branchKind === "jmp" &&
          di.branchTarget !== null &&
          internalEntrySet.has(di.branchTarget) &&
          di.branchTarget !== funcStart
        ) {
          tailCallOffsets.add(relOff);
        }
        sliceInsns.push({
          ...di,
          offset: relOff,
          branchTarget:
            di.branchTarget !== null
              ? di.branchKind === "call"
                ? di.branchTarget
                : di.branchTarget - funcStart
              : null,
        });
      }
      const jtCtx: JumpTableContext = {
        codeVa: CORE_BASE_VA + funcStart,
        roRegions: [{ va: rodataBaseVa, bytes: rodataBytes }],
        isPie: true,
      };
      const cert = certifyJumpTablesSelfContained(
        sliceInsns,
        funcEnd - funcStart,
        jtProfile,
        jtCtx,
        null,
        false,
        {
          noreturnCallOffsets,
          tailCallOffsets,
          allowOpaqueCalls: true,
          allowUnreachableNopPadding: true,
        },
      );
      if (!cert.ok) {
        return fail(
          "core-indirect-branch-forbidden",
          funcStart + cert.offset,
          `indirect jmp failed jump-table certification (${cert.code}): ${cert.message}`,
        );
      }
      for (let ci = 0; ci < cert.certifiedJumps.length; ci++) {
        const site = cert.certifiedJumps[ci]!;
        const absJmpOff = funcStart + site.jmpOffset;
        const absTargets: number[] = [];
        for (let ti = 0; ti < site.targetOffsets.length; ti++) {
          const absTarget = funcStart + site.targetOffsets[ti]!;
          if (!indexByOffset.has(absTarget) || findPlacedContaining(absTarget) !== null) {
            return fail(
              "core-indirect-branch-forbidden",
              absJmpOff,
              `certified jump-table target 0x${absTarget.toString(16)} is outside authored instructions`,
            );
          }
          absTargets.push(absTarget);
        }
        certifiedJumpTargets.set(absJmpOff, absTargets);
      }
      for (let li = 0; li < cert.certifiedLoadOffsets.length; li++) {
        certifiedJumpLoadOffsets.add(funcStart + cert.certifiedLoadOffsets[li]!);
      }
    }

    for (let k = 0; k < indirectJmpIndices.length; k++) {
      const jmpInsn = insns[indirectJmpIndices[k]!]!;
      if (!certifiedJumpTargets.has(jmpInsn.offset)) {
        return fail(
          "core-indirect-branch-forbidden",
          jmpInsn.offset,
          `indirect jmp at 0x${jmpInsn.offset.toString(16)} was not certified by a constant read-only jump table`,
        );
      }
    }
  }

  // Pass 2: Per-function CFG, constant stack depth, alignment, callee-saved, and post-call clobber verification.
  // Stream one entry at a time using reusable O(N) buffers (never retaining per-entry CFG maps
  // simultaneously across functions) and enforce a fail-closed total work budget across all entries.
  const MAX_TOTAL_CFG_VISITS = Math.max(insns.length * 16, 262_144);
  const MAX_TOTAL_FLOW_STEPS = Math.max(insns.length * 64, 524_288);
  let totalCfgVisits = 0;
  let totalFlowSteps = 0;

  const depthBuf = new Int32Array(insns.length);
  depthBuf.fill(-1);
  const activeBuf = new Uint8Array(insns.length);

  type SingleEntryCfgResult =
    | {
        readonly ok: true;
        readonly visited: number[];
        readonly succMap: Map<number, number[]> | null;
        readonly internalCalls: InternalCallEdge[];
        readonly localMaxStack: number;
        readonly hasRet: boolean;
      }
    | VerifyCoreFailure;

  const resetDepthBuf = (visited: readonly number[]): void => {
    for (let vi = 0; vi < visited.length; vi++) {
      const idx = visited[vi]!;
      depthBuf[idx] = -1;
      activeBuf[idx] = 0;
    }
  };

  const analyzeSingleEntryCfg = (
    entryOff: number,
    entryIdx: number,
    collectSuccs: boolean,
  ): SingleEntryCfgResult => {
    const visited: number[] = [];
    const succMap = collectSuccs ? new Map<number, number[]>() : null;
    const internalCalls: InternalCallEdge[] = [];
    let localMaxStack = 0;
    let hasRet = false;

    type DfsFrame = {
      readonly idx: number;
      readonly nextDepth: number;
      readonly succs: readonly number[];
      succPos: number;
    };

    const enterNode = (idx: number, curDepth: number): DfsFrame | VerifyCoreFailure | null => {
      const existing = depthBuf[idx]!;
      if (existing >= 0) {
        if (existing !== curDepth) {
          const insnOff = insns[idx]!.offset;
          if (activeBuf[idx] === 1) {
            return fail(
              "core-loop-stack-drift",
              insnOff,
              `loop back-edge to 0x${insnOff.toString(16)} drifts stack depth (${String(existing)} B vs ${String(curDepth)} B)`,
            );
          }
          return fail(
            "core-stack-join-mismatch",
            insnOff,
            `CFG join at 0x${insnOff.toString(16)} disagrees on stack depth (${String(existing)} B vs ${String(curDepth)} B)`,
          );
        }
        return null;
      }

      totalCfgVisits += 1;
      if (totalCfgVisits > MAX_TOTAL_CFG_VISITS) {
        return fail(
          "core-work-budget-exceeded",
          entryOff,
          `CFG analysis across ${String(entryOffsets.length)} internal entries exceeded ${String(MAX_TOTAL_CFG_VISITS)}-visit work budget`,
        );
      }

      depthBuf[idx] = curDepth;
      visited.push(idx);
      if (curDepth > localMaxStack) localMaxStack = curDepth;
      activeBuf[idx] = 1;

      const insn = insns[idx]!;
      const nextDepth = curDepth + stackDeltas[idx]!;
      if (nextDepth < 0) {
        return fail(
          "core-stack-underflow",
          insn.offset,
          `stack depth became negative (${String(nextDepth)} B) after '${insn.opName}' at 0x${insn.offset.toString(16)}`,
        );
      }
      if (nextDepth > localMaxStack) localMaxStack = nextDepth;

      const succs: number[] = [];
      if (isRetInsn(insn)) {
        hasRet = true;
        if (nextDepth !== 0) {
          return fail(
            "core-unbalanced-ret",
            insn.offset,
            `ret at 0x${insn.offset.toString(16)} exits with unbalanced stack depth ${String(nextDepth)} B (must be 0 B)`,
          );
        }
        if (isa === "aarch64" && nextDepth % 16 !== 0) {
          return fail("core-sp-unaligned", insn.offset, `ret at 0x${insn.offset.toString(16)} has unaligned SP`);
        }
      } else if (insn.branchKind === "call") {
        const target = insn.branchTarget as number;
        if (isa === "aarch64" && nextDepth % 16 !== 0) {
          return fail(
            "core-sp-unaligned",
            insn.offset,
            `bl at 0x${insn.offset.toString(16)} called with 16-byte-unaligned SP (stack depth ${String(nextDepth)} B)`,
          );
        }
        let isNoReturn = false;
        if (target < 0) {
          const slotIdx = slotIndexFromOffset(target);
          const spec = allowedSlotByIndex.get(slotIdx);
          if (spec !== undefined && spec.noreturn) {
            isNoReturn = true;
          }
        } else {
          internalCalls.push({
            calleeOffset: target,
            depthAtCall: nextDepth,
            callSiteOffset: insn.offset,
            isTailCall: false,
          });
        }
        if (!isNoReturn) {
          const nextByteOff = insn.offset + insn.length;
          if (idx + 1 >= insns.length || insns[idx + 1]!.offset !== nextByteOff) {
            return fail("core-fallthrough-past-end", insn.offset, `call at 0x${insn.offset.toString(16)} falls through past end of authored code`);
          }
          succs.push(idx + 1);
        }
      } else if (insn.branchKind === "jmp") {
        if (insn.branchTarget === null) {
          const jtTargets = certifiedJumpTargets.get(insn.offset);
          if (jtTargets === undefined || jtTargets.length === 0) {
            return fail(
              "core-indirect-branch-forbidden",
              insn.offset,
              `indirect jmp at 0x${insn.offset.toString(16)} has no certified jump-table targets`,
            );
          }
          for (let ti = 0; ti < jtTargets.length; ti++) {
            const tIdx = indexByOffset.get(jtTargets[ti]!);
            if (tIdx === undefined) {
              return fail(
                "core-branch-mid-insn",
                insn.offset,
                `jump-table target 0x${jtTargets[ti]!.toString(16)} lands mid-instruction`,
              );
            }
            if (!succs.includes(tIdx)) succs.push(tIdx);
          }
        } else {
          const target = insn.branchTarget;
          if (internalEntrySet.has(target) && target !== entryOff) {
            if (target === 0) {
              return fail(
                "core-recursion-forbidden",
                insn.offset,
                `cross-function tail call to core entry 0x0 at 0x${insn.offset.toString(16)} is forbidden`,
              );
            }
            if (nextDepth !== 0) {
              return fail(
                "core-unbalanced-ret",
                insn.offset,
                `direct tail call to 0x${target.toString(16)} at 0x${insn.offset.toString(16)} has unbalanced stack depth ${String(nextDepth)} B (must be 0 B)`,
              );
            }
            internalCalls.push({
              calleeOffset: target,
              depthAtCall: 0,
              callSiteOffset: insn.offset,
              isTailCall: true,
            });
          } else {
            const targetIdx = indexByOffset.get(target) as number;
            succs.push(targetIdx);
          }
        }
      } else if (insn.branchKind === "jcc") {
        const target = insn.branchTarget as number;
        if (target === 0 && entryOff !== 0) {
          return fail(
            "core-recursion-forbidden",
            insn.offset,
            `cross-function conditional branch to core entry 0x0 at 0x${insn.offset.toString(16)} is forbidden`,
          );
        }
        const targetIdx = indexByOffset.get(target) as number;
        const nextByteOff = insn.offset + insn.length;
        if (idx + 1 >= insns.length || insns[idx + 1]!.offset !== nextByteOff) {
          return fail("core-fallthrough-past-end", insn.offset, `conditional branch at 0x${insn.offset.toString(16)} falls through past end of authored code`);
        }
        succs.push(idx + 1);
        if (targetIdx !== idx + 1) succs.push(targetIdx);
      } else {
        const nextByteOff = insn.offset + insn.length;
        if (idx + 1 >= insns.length || insns[idx + 1]!.offset !== nextByteOff) {
          return fail("core-fallthrough-past-end", insn.offset, `instruction at 0x${insn.offset.toString(16)} falls through past end of authored code without ret or host_exit`);
        }
        succs.push(idx + 1);
      }

      if (succMap !== null) {
        succMap.set(idx, succs);
      }
      return { idx, nextDepth, succs, succPos: 0 };
    };

    const firstFrame = enterNode(entryIdx, 0);
    if (firstFrame !== null && "ok" in firstFrame) {
      resetDepthBuf(visited);
      return firstFrame;
    }
    const dfsFrames: DfsFrame[] = firstFrame !== null ? [firstFrame] : [];
    while (dfsFrames.length > 0) {
      const top = dfsFrames[dfsFrames.length - 1]!;
      if (top.succPos >= top.succs.length) {
        activeBuf[top.idx] = 0;
        dfsFrames.pop();
        continue;
      }
      const nextIdx = top.succs[top.succPos]!;
      top.succPos += 1;
      const entered = enterNode(nextIdx, top.nextDepth);
      if (entered !== null && "ok" in entered) {
        resetDepthBuf(visited);
        return entered;
      }
      if (entered !== null) {
        dfsFrames.push(entered);
      }
    }

    return { ok: true, visited, succMap, internalCalls, localMaxStack, hasRet };
  };

  // Pass 2a: Stream one entry at a time to verify constant stack depths and compute
  // `fnMayWriteCallerMemory` (freeing each entry's depth buffer immediately after summarizing).
  const fnMayWriteCallerMemory = new Set<number>();
  const fnCalleeEdges = new Map<number, Set<number>>();
  const fnAnalysisByOffset = new Map<number, FunctionAnalysis>();
  const spName = isa === "x86_64" ? "rsp" : "sp";

  for (let fi = 0; fi < entryOffsets.length; fi++) {
    const entryOff = entryOffsets[fi]!;
    const entryIdx = indexByOffset.get(entryOff);
    if (entryIdx === undefined) {
      return fail("core-branch-mid-insn", entryOff, `function entry 0x${entryOff.toString(16)} is not an instruction boundary`);
    }
    const cfgRes = analyzeSingleEntryCfg(entryOff, entryIdx, false);
    if (!cfgRes.ok) return cfgRes;

    const callees = new Set<number>();
    fnCalleeEdges.set(entryOff, callees);
    for (let ci = 0; ci < cfgRes.internalCalls.length; ci++) {
      callees.add(cfgRes.internalCalls[ci]!.calleeOffset);
    }

    for (let vi = 0; vi < cfgRes.visited.length; vi++) {
      const idx = cfgRes.visited[vi]!;
      const curDepth = depthBuf[idx]!;
      const insn = insns[idx]!;
      if (insn.opClass === "string") {
        fnMayWriteCallerMemory.add(entryOff);
      }
      const isUnboundedBitTest = isa === "x86_64" && insn.opClass === "bittest" && insn.srcReg !== null;
      const baseDepthForWrite = isa === "x86_64" && insn.opClass === "pop" ? curDepth + stackDeltas[idx]! : curDepth;
      for (let mi = 0; mi < insn.memAccess.length; mi++) {
        const ma = insn.memAccess[mi]!;
        if (ma.kind !== "write" && ma.kind !== "readwrite") continue;
        if (ma.base !== spName) {
          fnMayWriteCallerMemory.add(entryOff);
        } else {
          const writeWidth = ma.width > 0 ? ma.width : 8;
          if (isUnboundedBitTest || ma.index !== null || ma.width <= 0 || ma.disp + writeWidth > baseDepthForWrite) {
            fnMayWriteCallerMemory.add(entryOff);
          }
        }
      }
      if (insn.branchKind === "call") {
        const target = insn.branchTarget as number;
        if (target < 0) {
          const spec = allowedSlotByIndex.get(slotIndexFromOffset(target));
          if (spec !== undefined) {
            for (let ai = 0; ai < spec.args.length; ai++) {
              if (spec.args[ai]!.kind === "ptr_w") {
                fnMayWriteCallerMemory.add(entryOff);
                break;
              }
            }
          }
        } else if (placedByEntry.has(target)) {
          fnMayWriteCallerMemory.add(entryOff);
        }
      }
    }

    fnAnalysisByOffset.set(entryOff, {
      entryOffset: entryOff,
      localMaxStackBytes: cfgRes.localMaxStack,
      hasRet: cfgRes.hasRet,
      internalCalls: cfgRes.internalCalls,
    });
    resetDepthBuf(cfgRes.visited);
  }

  let propChanged = true;
  while (propChanged) {
    propChanged = false;
    for (const [caller, callees] of fnCalleeEdges) {
      if (fnMayWriteCallerMemory.has(caller)) continue;
      for (const callee of callees) {
        if (fnMayWriteCallerMemory.has(callee)) {
          fnMayWriteCallerMemory.add(caller);
          propChanged = true;
          break;
        }
      }
    }
  }

  // Pass 2b: Stream forward dataflow one entry at a time (freeing each entry's maps immediately).
  for (let fi = 0; fi < entryOffsets.length; fi++) {
    const entryOff = entryOffsets[fi]!;
    const entryIdx = indexByOffset.get(entryOff)!;
    const cfgRes = analyzeSingleEntryCfg(entryOff, entryIdx, true);
    if (!cfgRes.ok) return cfgRes;
    const succMap = cfgRes.succMap!;

    const inState = new Map<number, FlowState>();
    const widenedPtrs = new Map<number, Set<string>>();
    const widenedInts = new Map<number, Set<string>>();
    const isMain = entryOff === 0 && opts.entryMode !== "leaf";
    const initNonStackPtrs = new Map<string, number>();
    const initNonStackInts = new Map<string, number>();
    if (opts.entryMode === "leaf" && entryOff === 0 && isa === "x86_64") {
      if (opts.nonStackPtrRegs !== undefined) {
        for (let pi = 0; pi < opts.nonStackPtrRegs.length; pi++) {
          const r = normalizeX64Reg(opts.nonStackPtrRegs[pi]!);
          if (r !== "rsp") initNonStackPtrs.set(r, 0);
        }
      }
      if (opts.nonStackIntRegs !== undefined) {
        for (let pi = 0; pi < opts.nonStackIntRegs.length; pi++) {
          const r = normalizeX64Reg(opts.nonStackIntRegs[pi]!);
          if (r !== "rsp" && !initNonStackPtrs.has(r)) {
            initNonStackInts.set(r, DEFAULT_HINT_INT_MAX);
          }
        }
      }
    }
    inState.set(entryIdx, {
      defined: initialDefinedRegs(isa, isMain),
      preserved: initialPreservedCalleeSaved(isa),
      savedSlots: new Map<number, string>(),
      nonStackPtrMaxOff: initNonStackPtrs,
      nonStackIntMax: initNonStackInts,
      probedDepth: 0,
    });

    const worklist: number[] = [entryIdx];
    const inQueue = new Set<number>([entryIdx]);

    const stepInsn = (idx: number, state: FlowState): { readonly next: FlowState } | VerifyCoreFailure => {
      const insn = insns[idx]!;
      const curDepth = depthBuf[idx]!;
      const nextDepth = curDepth + stackDeltas[idx]!;

      // Check register reads against currently defined set.
      const reads = requiredReadKeys(isa, insn);
      for (let ri = 0; ri < reads.length; ri++) {
        const key = reads[ri]!;
        if (!state.defined.has(key)) {
          return fail(
            "core-clobbered-reg-read",
            insn.offset,
            `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} reads undefined or post-call-clobbered register '${key}'`,
          );
        }
      }

      // If this is a host call, also check all argument registers required by the slot signature.
      if (insn.branchKind === "call" && (insn.branchTarget as number) < 0) {
        const slotIdx = slotIndexFromOffset(insn.branchTarget as number);
        const spec = allowedSlotByIndex.get(slotIdx)!;
        const argRegs = isa === "x86_64" ? X64_ARG_REGS : ARM64_ARG_REGS;
        for (let ai = 0; ai < spec.args.length; ai++) {
          const argReg = argRegs[ai]!;
          const argDefined =
            isa === "x86_64"
              ? state.defined.has(argReg + ":b0") &&
                state.defined.has(argReg + ":b1") &&
                state.defined.has(argReg + ":hi")
              : state.defined.has(argReg);
          if (!argDefined) {
            return fail(
              "core-clobbered-reg-read",
              insn.offset,
              `host call '${spec.name}' at 0x${insn.offset.toString(16)} reads undefined/clobbered argument register '${argReg}' (${spec.args[ai]!.name})`,
            );
          }
        }
      }

      // Check ret and direct tail-call callee-saved preservation.
      const isDirectTailCall =
        insn.branchKind === "jmp" &&
        insn.branchTarget !== null &&
        internalEntrySet.has(insn.branchTarget) &&
        insn.branchTarget !== entryOff;
      if (isRetInsn(insn) || isDirectTailCall) {
        const calleeList = isa === "x86_64" ? X64_CALLEE_SAVED : ARM64_CALLEE_SAVED;
        for (let ci = 0; ci < calleeList.length; ci++) {
          const reg = calleeList[ci]!;
          if (!state.preserved.has(reg)) {
            return fail(
              "core-callee-saved-clobbered",
              insn.offset,
              `${isDirectTailCall ? "tail call" : "ret"} at 0x${insn.offset.toString(16)} exits without restoring callee-saved register '${reg}'`,
            );
          }
        }
      }

      const nextDefined = new Set<string>(state.defined);
      const nextPreserved = new Set<string>(state.preserved);
      const nextSlots = new Map<number, string>(state.savedSlots);
      const nextPtrs = new Map<string, number>(state.nonStackPtrMaxOff);
      const nextInts = new Map<string, number>(state.nonStackIntMax);

      if (insn.branchKind === "call") {
        const target = insn.branchTarget as number;
        let isNoReturn = false;
        let mayWriteCallerMemory = false;
        if (target < 0) {
          const spec = allowedSlotByIndex.get(slotIndexFromOffset(target));
          if (spec !== undefined) {
            if (spec.noreturn) isNoReturn = true;
            for (let ai = 0; ai < spec.args.length; ai++) {
              if (spec.args[ai]!.kind === "ptr_w") {
                mayWriteCallerMemory = true;
                break;
              }
            }
          }
        } else if (fnMayWriteCallerMemory.has(target) || placedByEntry.has(target)) {
          mayWriteCallerMemory = true;
        }
        applyPostCallClobbers(isa, nextDefined, isNoReturn);
        if (isa === "x86_64") {
          for (let ci = 0; ci < X64_CALLER_SAVED_GPRS.length; ci++) {
            nextPtrs.delete(X64_CALLER_SAVED_GPRS[ci]!);
            nextInts.delete(X64_CALLER_SAVED_GPRS[ci]!);
          }
        }
        if (isa === "aarch64") {
          nextPreserved.delete("x30");
        }
        // Any host call or callee that writes through a caller-supplied buffer may overwrite
        // saved callee-saved / return-address stack slots; invalidate saved-slot provenance
        // unless Phase 3 (`verifyWriteSafety`) is verifying per-store/call disjointness.
        // Never defer AArch64 vector `v8_lo..v15_lo` (`d8..d15`) slots, which Phase 3 does not track.
        if (mayWriteCallerMemory) {
          if (!deferCalleeSpill) {
            nextSlots.clear();
          } else if (isa === "aarch64") {
            for (const [slotOff, regKey] of Array.from(nextSlots.entries())) {
              if (regKey.startsWith("v")) {
                nextSlots.delete(slotOff);
              }
            }
          }
        }
        let nextCallProbed = state.probedDepth;
        if (enforceStackProbes) {
          if (isa === "x86_64") {
            const callTouchDepth = nextDepth + 8;
            if (callTouchDepth - nextCallProbed > STACK_PROBE_PAGE_BYTES) {
              return fail(
                "core-stack-probe-missing",
                insn.offset,
                `call at stack depth ${String(nextDepth)} B skips > ${String(STACK_PROBE_PAGE_BYTES)} B unprobed gap (last probed ${String(nextCallProbed)} B)`,
              );
            }
            if (callTouchDepth > nextCallProbed) nextCallProbed = callTouchDepth;
          } else if (nextDepth > nextCallProbed) {
            return fail(
              "core-stack-probe-missing",
              insn.offset,
              `bl at stack depth ${String(nextDepth)} B requires probing [sp] first (last probed ${String(nextCallProbed)} B)`,
            );
          }
        }
        return {
          next: {
            defined: nextDefined,
            preserved: nextPreserved,
            savedSlots: nextSlots,
            nonStackPtrMaxOff: nextPtrs,
            nonStackIntMax: nextInts,
            probedDepth: nextCallProbed,
          },
        };
      }

      // Track stack-slot saves and restores of entry callee-saved registers.
      // Any load/store that does not match an exact SP-based fast path MUST run the generic fallback.
      const isX64RegPush =
        isa === "x86_64" &&
        insn.opClass === "push" &&
        insn.readsRegs.length === 1 &&
        insn.immediate === null &&
        !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
      const isX64RegPop =
        isa === "x86_64" &&
        insn.opClass === "pop" &&
        insn.writesRegs.length === 1 &&
        !insn.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite");

      let handledCalleeSlot = false;
      if (isX64RegPush) {
        handledCalleeSlot = true;
        const pushed = normalizeX64Reg(insn.readsRegs[0]!);
        const slotOff = nextDepth; // distance below function-entry SP
        if (isX64CalleeSaved(pushed) && state.preserved.has(pushed)) {
          nextSlots.set(slotOff, pushed);
        } else {
          nextSlots.delete(slotOff);
        }
      } else if (isa === "x86_64" && insn.opClass === "push") {
        // Memory `push [reg]` / `push [rsp]` or immediate `push imm`: never saves `reg` itself.
        handledCalleeSlot = true;
        nextSlots.delete(nextDepth);
      } else if (isX64RegPop) {
        handledCalleeSlot = true;
        const popped = normalizeX64Reg(insn.writesRegs[0]!);
        const slotOff = curDepth;
        const saved = state.savedSlots.get(slotOff);
        nextSlots.delete(slotOff);
        if (saved !== undefined && saved === popped) {
          nextPreserved.add(popped);
        } else if (isX64CalleeSaved(popped)) {
          nextPreserved.delete(popped);
        }
      } else if (
        isa === "aarch64" &&
        (insn.opName === "stp" || insn.opName === "str") &&
        insn.memAccess.length >= 1 &&
        insn.memAccess.every((m) => m.base === "sp" && m.index === null)
      ) {
        handledCalleeSlot = true;
        const ma = insn.memAccess[0]!;
        // `decodeArm64Leaf` expresses `ma.disp` relative to OLD SP (`curDepth`) for pre-, post-, and non-writeback forms.
        const off0 = curDepth - ma.disp;
        // Invalidate any previously saved 8-byte slot overlapping this store range first.
        const storeWidth = insn.opName === "stp" ? ma.width * 2 : ma.width;
        const storeHi = off0;
        const storeLo = off0 - storeWidth;
        for (const slotOff of Array.from(nextSlots.keys())) {
          if (slotOff - 8 < storeHi && storeLo < slotOff) {
            nextSlots.delete(slotOff);
          }
        }
        if (insn.opWidth >= 64 && insn.opName === "stp" && insn.readsRegs.length >= 2) {
          const r0 = arm64CalleeSavedKey(insn.readsRegs[0]!);
          const r1 = arm64CalleeSavedKey(insn.readsRegs[1]!);
          if (r0.length > 0 && state.preserved.has(r0) && off0 >= 8 && off0 <= nextDepth) {
            nextSlots.set(off0, r0);
          }
          const off1 = off0 - ma.width;
          if (r1.length > 0 && state.preserved.has(r1) && off1 >= 8 && off1 <= nextDepth) {
            nextSlots.set(off1, r1);
          }
        } else if (insn.opWidth >= 64 && insn.opName === "str" && insn.readsRegs.length >= 1) {
          const r0 = arm64CalleeSavedKey(insn.readsRegs[0]!);
          if (r0.length > 0 && state.preserved.has(r0) && off0 >= 8 && off0 <= nextDepth) {
            nextSlots.set(off0, r0);
          }
        }
      } else if (
        isa === "aarch64" &&
        (insn.opName === "ldp" || insn.opName === "ldr") &&
        insn.memAccess.length >= 1 &&
        insn.memAccess.every((m) => m.base === "sp" && m.index === null)
      ) {
        handledCalleeSlot = true;
        const ma = insn.memAccess[0]!;
        // `decodeArm64Leaf` expresses `ma.disp` relative to OLD SP (`curDepth`) for pre-, post-, and non-writeback forms.
        const off0 = curDepth - ma.disp;
        if (insn.opWidth >= 64 && insn.opName === "ldp" && insn.writesRegs.length >= 2) {
          const r0 = arm64CalleeSavedKey(insn.writesRegs[0]!);
          const r1 = arm64CalleeSavedKey(insn.writesRegs[1]!);
          if (r0.length > 0) {
            if (state.savedSlots.get(off0) === r0) nextPreserved.add(r0);
            else nextPreserved.delete(r0);
          }
          if (r1.length > 0) {
            if (state.savedSlots.get(off0 - ma.width) === r1) nextPreserved.add(r1);
            else nextPreserved.delete(r1);
          }
        } else if (insn.opWidth >= 64 && insn.opName === "ldr" && insn.writesRegs.length >= 1) {
          const r0 = arm64CalleeSavedKey(insn.writesRegs[0]!);
          if (r0.length > 0) {
            if (state.savedSlots.get(off0) === r0) nextPreserved.add(r0);
            else nextPreserved.delete(r0);
          }
        } else {
          for (let wi = 0; wi < insn.writesRegs.length; wi++) {
            const w = arm64CalleeSavedKey(insn.writesRegs[wi]!);
            if (w.length > 0) nextPreserved.delete(w);
          }
        }
      }

      if (!handledCalleeSlot) {
        // Any general store to stack invalidates overlapping 8-byte saved slots; unknown-base stores clear all saved slots.
        // Note: `pop [rsp + disp]` computes its effective address using POST-increment RSP (`nextDepth`);
        // register-indexed memory `bts/btr/btc` adds an unbounded signed bit-offset displacement to the base.
        const isUnboundedBitTest = isa === "x86_64" && insn.opClass === "bittest" && insn.srcReg !== null;
        const baseDepthForWrite = isa === "x86_64" && insn.opClass === "pop" ? nextDepth : curDepth;
        for (let m = 0; m < insn.memAccess.length; m++) {
          const ma = insn.memAccess[m]!;
          if (ma.kind === "write" || ma.kind === "readwrite") {
            if (!isUnboundedBitTest && ma.base === (isa === "x86_64" ? "rsp" : "sp") && ma.index === null) {
              const storeHi = baseDepthForWrite - ma.disp;
              const storeLo = storeHi - ma.width;
              for (const slotOff of Array.from(nextSlots.keys())) {
                if (slotOff - 8 < storeHi && storeLo < slotOff) {
                  nextSlots.delete(slotOff);
                }
              }
            } else {
              // Preserve saved stack slots ONLY when the store base is a verified leaf-contract
              // non-stack pointer (never derived from `rsp` or loaded from memory) and any index
              // register is a proven bounded non-negative offset, AND total upper bound stays within
              // `MAX_NONNEG_OFFSET` (proving the full store range `[addr, addr + width)` stays >= entry_rsp
              // without 64-bit wraparound); otherwise fail closed and invalidate all saved slots.
              const normBase = isa === "x86_64" && ma.base !== null ? normalizeX64Reg(ma.base) : null;
              const normIdx = isa === "x86_64" && ma.index !== null ? normalizeX64Reg(ma.index) : null;
              const basePtrHi = normBase !== null ? state.nonStackPtrMaxOff.get(normBase) : undefined;
              const idxIntHi = normIdx === null ? 0 : state.nonStackIntMax.get(normIdx);
              const totalHi =
                basePtrHi !== undefined && idxIntHi !== undefined && ma.disp >= 0 && ma.width > 0
                  ? boundedNonNeg(basePtrHi + idxIntHi * ma.scale + ma.disp + ma.width)
                  : null;
              const provablyNonStack =
                isa === "x86_64" &&
                opts.entryMode === "leaf" &&
                !isUnboundedBitTest &&
                insn.opClass !== "bittest" &&
                ((opts.provedNonStackStoreOffsets !== undefined &&
                  opts.provedNonStackStoreOffsets.has(insn.offset)) ||
                  (ma.indexSigned32 !== true && totalHi !== null));
              if (!provablyNonStack) {
                if (!deferCalleeSpill) {
                  nextSlots.clear();
                } else if (isa === "aarch64") {
                  // Phase 3 (`write-safety.ts`) checks GPR callee-saved spills; never defer AArch64 vector `v8_lo..v15_lo` spills!
                  for (const [slotOff, regKey] of Array.from(nextSlots.entries())) {
                    if (regKey.startsWith("v")) {
                      nextSlots.delete(slotOff);
                    }
                  }
                }
              }
            }
          }
        }
        if (insn.opClass === "string" && !deferCalleeSpill) {
          const strSpec = parseX64StringOp(insn);
          if (strSpec === null || strSpec.writesDst) {
            nextSlots.clear();
          }
        }
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          if (isa === "x86_64") {
            const w = normalizeX64Reg(insn.writesRegs[wi]!);
            if (isX64CalleeSaved(w)) nextPreserved.delete(w);
          } else {
            const w = arm64CalleeSavedKey(insn.writesRegs[wi]!);
            if (w.length > 0) nextPreserved.delete(w);
          }
        }
      }

      // Whenever the stack shrinks, invalidate any saved slot that now lies below SP.
      if (nextDepth < curDepth) {
        for (const slotOff of Array.from(nextSlots.keys())) {
          if (slotOff > nextDepth) {
            nextSlots.delete(slotOff);
          }
        }
      }

      // Apply defined-register writes.
      const normDstX64 = insn.dstReg !== null ? normalizeX64Reg(insn.dstReg) : "";
      for (let wi = 0; wi < insn.writesRegs.length; wi++) {
        const raw = insn.writesRegs[wi]!;
        if (isa === "x86_64") {
          if (raw.startsWith("xmm") || raw.startsWith("ymm") || raw.startsWith("zmm") || raw.startsWith("k")) {
            addX64VectorWrite(nextDefined, raw, insn, state.defined);
          } else {
            const gpr = normalizeX64Reg(raw);
            let sub: SubRegKind | null = x64SubRegForRawName(raw);
            if (sub === null && gpr === normDstX64 && insn.dstSubReg !== null) sub = insn.dstSubReg;
            addX64GprSubWrite(nextDefined, gpr, sub, insn.opWidth);
          }
        } else {
          const norm = normalizeArm64Reg(raw);
          const vi = arm64VecIndex(norm);
          if (vi >= 0) {
            nextDefined.add("v" + String(vi) + "_lo");
            if (insn.opWidth > 64) {
              nextDefined.add("v" + String(vi) + "_hi");
            }
          } else if (norm !== "xzr") {
            nextDefined.add(norm);
          }
        }
      }

      applyFlagWrites(isa, insn, nextDefined);
      updateNonStackProvenance(isa, insn, state, nextPtrs, nextInts);

      let nextProbed = state.probedDepth;
      if (enforceStackProbes) {
        const delta = stackDeltas[idx]!;
        const isAddressCalcOrNop =
          insn.opName === "lea" || insn.opClass === "lea" || insn.opClass === "nop";
        const isUnconditionalMemTouch =
          !isAddressCalcOrNop &&
          (insn.evexMask === undefined || insn.evexMask === 0) &&
          insn.opClass !== "sve_mem" &&
          !insn.opName.startsWith("prfm") &&
          !insn.opName.startsWith("prefetch");
        const isPreWritebackSp =
          (isa === "x86_64" && insn.opClass === "push") ||
          (isa === "aarch64" && insn.writeback === "pre" && delta > 0);
        if (isPreWritebackSp) {
          if (nextDepth - nextProbed > STACK_PROBE_PAGE_BYTES) {
            return fail(
              "core-stack-probe-missing",
              insn.offset,
              `stack access at depth ${String(nextDepth)} B skips > ${String(STACK_PROBE_PAGE_BYTES)} B unprobed gap (last probed ${String(nextProbed)} B)`,
            );
          }
          if (nextDepth > nextProbed) nextProbed = nextDepth;
        } else if (!isAddressCalcOrNop) {
          for (let mi = 0; mi < insn.memAccess.length; mi++) {
            const ma = insn.memAccess[mi]!;
            if (ma.base !== spName) continue;
            if (ma.width <= 0) continue;
            if (ma.kind !== "read" && ma.kind !== "write" && ma.kind !== "readwrite") continue;
            if (ma.index === null && ma.disp >= 0) {
              const touchDepth = curDepth - ma.disp;
              if (touchDepth > nextProbed) {
                if (touchDepth - nextProbed > STACK_PROBE_PAGE_BYTES) {
                  return fail(
                    "core-stack-probe-missing",
                    insn.offset,
                    `stack access [${spName}+0x${ma.disp.toString(16)}] at depth ${String(touchDepth)} B skips > ${String(STACK_PROBE_PAGE_BYTES)} B unprobed gap (last probed ${String(nextProbed)} B)`,
                  );
                }
                if (isUnconditionalMemTouch) {
                  nextProbed = touchDepth;
                }
              }
            } else if (curDepth - nextProbed > STACK_PROBE_PAGE_BYTES) {
              return fail(
                "core-stack-probe-missing",
                insn.offset,
                `indexed stack access at depth ${String(curDepth)} B requires probing within ${String(STACK_PROBE_PAGE_BYTES)} B (last probed ${String(nextProbed)} B)`,
              );
            }
          }
        }

        // Prevent unprobed SP pointer escape (`mov rbx, rsp` / `lea rbx, [rsp+...]` / `add x1, sp, ...`).
        if ((insn.memAccess.length === 0 || isAddressCalcOrNop) && insn.branchKind === null) {
          let readsSp = false;
          for (let ri = 0; ri < insn.readsRegs.length; ri++) {
            const norm = isa === "x86_64" ? normalizeX64Reg(insn.readsRegs[ri]!) : normalizeArm64Reg(insn.readsRegs[ri]!);
            if (norm === spName) {
              readsSp = true;
              break;
            }
          }
          if (readsSp) {
            let writesOther = false;
            for (let wi = 0; wi < insn.writesRegs.length; wi++) {
              const norm = isa === "x86_64" ? normalizeX64Reg(insn.writesRegs[wi]!) : normalizeArm64Reg(insn.writesRegs[wi]!);
              if (norm !== spName) {
                writesOther = true;
                break;
              }
            }
            if (writesOther && curDepth - nextProbed > STACK_PROBE_PAGE_BYTES) {
              return fail(
                "core-stack-probe-missing",
                insn.offset,
                `deriving pointer from ${spName} at depth ${String(curDepth)} B before probing within ${String(STACK_PROBE_PAGE_BYTES)} B (last probed ${String(nextProbed)} B)`,
              );
            }
          }
        }

        if (delta < 0 || isRetInsn(insn)) {
          if (curDepth - nextProbed > STACK_PROBE_PAGE_BYTES) {
            return fail(
              "core-stack-probe-missing",
              insn.offset,
              `stack allocation of ${String(curDepth)} B exceeds ${String(STACK_PROBE_PAGE_BYTES)} B without page-touching probes (last probed ${String(nextProbed)} B)`,
            );
          }
          if (nextDepth < nextProbed) nextProbed = nextDepth;
        }
      }

      return {
        next: {
          defined: nextDefined,
          preserved: nextPreserved,
          savedSlots: nextSlots,
          nonStackPtrMaxOff: nextPtrs,
          nonStackIntMax: nextInts,
          probedDepth: nextProbed,
        },
      };
    };

    let wlHead = 0;
    while (wlHead < worklist.length) {
      totalFlowSteps += 1;
      if (totalFlowSteps > MAX_TOTAL_FLOW_STEPS) {
        resetDepthBuf(cfgRes.visited);
        return fail(
          "core-work-budget-exceeded",
          entryOff,
          `dataflow analysis across ${String(entryOffsets.length)} internal entries exceeded ${String(MAX_TOTAL_FLOW_STEPS)}-step work budget`,
        );
      }
      const idx = worklist[wlHead]!;
      wlHead += 1;
      inQueue.delete(idx);
      const state = inState.get(idx)!;
      const stepRes = stepInsn(idx, state);
      if ("ok" in stepRes) {
        resetDepthBuf(cfgRes.visited);
        return stepRes;
      }
      const outState = stepRes.next;

      const succs = succMap.get(idx) ?? [];
      for (let si = 0; si < succs.length; si++) {
        const sIdx = succs[si]!;
        const prevIn = inState.get(sIdx);
        if (prevIn === undefined) {
          inState.set(sIdx, {
            defined: new Set<string>(outState.defined),
            preserved: new Set<string>(outState.preserved),
            savedSlots: new Map<number, string>(outState.savedSlots),
            nonStackPtrMaxOff: new Map<string, number>(outState.nonStackPtrMaxOff),
            nonStackIntMax: new Map<string, number>(outState.nonStackIntMax),
            probedDepth: outState.probedDepth,
          });
          if (!inQueue.has(sIdx)) {
            worklist.push(sIdx);
            inQueue.add(sIdx);
          }
        } else {
          let wPtr = widenedPtrs.get(sIdx);
          if (wPtr === undefined) {
            wPtr = new Set<string>();
            widenedPtrs.set(sIdx, wPtr);
          }
          let wInt = widenedInts.get(sIdx);
          if (wInt === undefined) {
            wInt = new Set<string>();
            widenedInts.set(sIdx, wInt);
          }
          const mergedDef = intersectStrings(prevIn.defined, outState.defined);
          const mergedPres = intersectStrings(prevIn.preserved, outState.preserved);
          const mergedSlots = intersectSlotMap(prevIn.savedSlots, outState.savedSlots);
          const mergedPtrs = joinBoundMap(prevIn.nonStackPtrMaxOff, outState.nonStackPtrMaxOff, wPtr);
          const mergedInts = joinBoundMap(prevIn.nonStackIntMax, outState.nonStackIntMax, wInt);
          const mergedProbed = Math.min(prevIn.probedDepth, outState.probedDepth);
          if (
            !sameStringSet(mergedDef, prevIn.defined) ||
            !sameStringSet(mergedPres, prevIn.preserved) ||
            !sameSlotMap(mergedSlots, prevIn.savedSlots) ||
            !sameBoundMap(mergedPtrs, prevIn.nonStackPtrMaxOff) ||
            !sameBoundMap(mergedInts, prevIn.nonStackIntMax) ||
            mergedProbed !== prevIn.probedDepth
          ) {
            inState.set(sIdx, {
              defined: mergedDef,
              preserved: mergedPres,
              savedSlots: mergedSlots,
              nonStackPtrMaxOff: mergedPtrs,
              nonStackIntMax: mergedInts,
              probedDepth: mergedProbed,
            });
            if (!inQueue.has(sIdx)) {
              worklist.push(sIdx);
              inQueue.add(sIdx);
            }
          }
        }
      }
    }

    // Re-check every reachable instruction at its converged fixpoint state.
    for (const [idx, state] of inState) {
      const checkRes = stepInsn(idx, state);
      if ("ok" in checkRes) {
        resetDepthBuf(cfgRes.visited);
        return checkRes;
      }
    }

    resetDepthBuf(cfgRes.visited);
  }

  // Pass 3: Static call-graph cycle refusal & total worst-case stack ceiling check.
  // Direct tail calls (`isTailCall === true`, `depthAtCall === 0`) add zero stack bytes and are
  // permitted even in pure tail-call cycles; any cycle containing a non-tail `call` fails closed.
  const callPushBytes = isa === "x86_64" ? 8 : 0;
  const tarjanIndex = new Map<number, number>();
  const tarjanLow = new Map<number, number>();
  const tarjanOnStack = new Set<number>();
  const tarjanStack: number[] = [];
  let nextTarjanIdx = 0;
  const sccs: number[][] = [];
  const sccOf = new Map<number, number>();

  const runTarjan = (startNode: number): VerifyCoreFailure | null => {
    type Frame = {
      readonly node: number;
      readonly edges: readonly InternalCallEdge[];
      edgePos: number;
    };
    const getEdges = (n: number): readonly InternalCallEdge[] | VerifyCoreFailure => {
      if (placedByEntry.has(n)) return [];
      const fn = fnAnalysisByOffset.get(n);
      if (fn === undefined) {
        return fail("core-branch-out-of-range", n, `missing function analysis for offset 0x${n.toString(16)}`);
      }
      return fn.internalCalls;
    };
    const initEdges = getEdges(startNode);
    if (!Array.isArray(initEdges)) return initEdges as VerifyCoreFailure;
    tarjanIndex.set(startNode, nextTarjanIdx);
    tarjanLow.set(startNode, nextTarjanIdx);
    nextTarjanIdx += 1;
    tarjanStack.push(startNode);
    tarjanOnStack.add(startNode);
    const frames: Frame[] = [{ node: startNode, edges: initEdges, edgePos: 0 }];

    while (frames.length > 0) {
      const top = frames[frames.length - 1]!;
      if (top.edgePos < top.edges.length) {
        const edge = top.edges[top.edgePos]!;
        top.edgePos += 1;
        const w = edge.calleeOffset;
        if (!tarjanIndex.has(w)) {
          const wEdges = getEdges(w);
          if (!Array.isArray(wEdges)) return wEdges as VerifyCoreFailure;
          tarjanIndex.set(w, nextTarjanIdx);
          tarjanLow.set(w, nextTarjanIdx);
          nextTarjanIdx += 1;
          tarjanStack.push(w);
          tarjanOnStack.add(w);
          frames.push({ node: w, edges: wEdges, edgePos: 0 });
        } else if (tarjanOnStack.has(w)) {
          const curLow = tarjanLow.get(top.node)!;
          const wIdx = tarjanIndex.get(w)!;
          if (wIdx < curLow) tarjanLow.set(top.node, wIdx);
        }
      } else {
        const v = top.node;
        frames.pop();
        const vLow = tarjanLow.get(v)!;
        if (frames.length > 0) {
          const parent = frames[frames.length - 1]!.node;
          const pLow = tarjanLow.get(parent)!;
          if (vLow < pLow) tarjanLow.set(parent, vLow);
        }
        if (vLow === tarjanIndex.get(v)!) {
          const sccId = sccs.length;
          const comp: number[] = [];
          while (tarjanStack.length > 0) {
            const w = tarjanStack.pop()!;
            tarjanOnStack.delete(w);
            sccOf.set(w, sccId);
            comp.push(w);
            if (w === v) break;
          }
          sccs.push(comp);
        }
      }
    }
    return null;
  };

  const tarjanErr = runTarjan(0);
  if (tarjanErr !== null) return tarjanErr;

  // Tarjan yields SCCs in reverse topological order (callees before callers).
  const sccTotalStack = new Map<number, number>();
  for (let si = 0; si < sccs.length; si++) {
    const comp = sccs[si]!;
    const compSet = new Set<number>(comp);
    let compWorst = 0;
    for (let ci = 0; ci < comp.length; ci++) {
      const u = comp[ci]!;
      const placed = placedByEntry.get(u);
      if (placed !== undefined) {
        if (placed.stackBytes > compWorst) compWorst = placed.stackBytes;
        continue;
      }
      const fn = fnAnalysisByOffset.get(u)!;
      if (fn.localMaxStackBytes > compWorst) compWorst = fn.localMaxStackBytes;
      for (let ei = 0; ei < fn.internalCalls.length; ei++) {
        const edge = fn.internalCalls[ei]!;
        if (compSet.has(edge.calleeOffset)) {
          if (!edge.isTailCall) {
            return fail(
              "core-recursion-forbidden",
              edge.calleeOffset,
              `recursive call cycle detected at function offset 0x${edge.calleeOffset.toString(16)}; recursion is forbidden in portable cores`,
            );
          }
          // Pure tail-call edge inside SCC (`depthAtCall === 0`): adds zero stack growth.
          continue;
        }
        const calleeScc = sccOf.get(edge.calleeOffset)!;
        const calleeStack = sccTotalStack.get(calleeScc)!;
        const totalThroughCall = edge.isTailCall
          ? calleeStack
          : edge.depthAtCall + callPushBytes + calleeStack;
        if (totalThroughCall > compWorst) compWorst = totalThroughCall;
      }
    }
    sccTotalStack.set(si, compWorst);
  }

  const totalStack = sccTotalStack.get(sccOf.get(0)!)!;
  if (totalStack > maxAllowedStack) {
    return fail(
      "core-stack-ceiling-exceeded",
      0,
      `static worst-case stack depth ${String(totalStack)} B exceeds portable ceiling ${String(maxAllowedStack)} B`,
    );
  }

  // `coreMainReturns`: true iff `0` or any function reachable from `0` via direct tail calls has a reachable `ret`.
  let mainReturns = false;
  const tailReachSeen = new Set<number>([0]);
  const tailReachQueue: number[] = [0];
  for (let qi = 0; qi < tailReachQueue.length; qi++) {
    const curOff = tailReachQueue[qi]!;
    if (placedByEntry.has(curOff)) {
      mainReturns = true;
      break;
    }
    const fn = fnAnalysisByOffset.get(curOff);
    if (fn === undefined) continue;
    if (fn.hasRet) {
      mainReturns = true;
      break;
    }
    for (let ei = 0; ei < fn.internalCalls.length; ei++) {
      const edge = fn.internalCalls[ei]!;
      if (edge.isTailCall && !tailReachSeen.has(edge.calleeOffset)) {
        tailReachSeen.add(edge.calleeOffset);
        tailReachQueue.push(edge.calleeOffset);
      }
    }
  }

  if (opts.entryMode === "leaf") {
    if (calledSlotNames.size > 0) {
      return fail("core-leaf-host-call-forbidden", 0, "leaf entryMode cannot call host-abi slots");
    }
    if (!mainReturns) {
      return fail("core-leaf-missing-ret", 0, "leaf entryMode must have at least one reachable ret");
    }
  }
  return {
    ok: true,
    isa,
    cpuLevel: declaredPortableLevel,
    insnCount: insns.length,
    functionEntries: entryOffsets,
    calledHostSlots: Array.from(calledSlotNames).sort(),
    maxStackBytes: totalStack,
    coreMainReturns: mainReturns,
    ...(certifiedJumpTargets.size > 0 ? { certifiedJumpTargets, certifiedJumpLoadOffsets } : {}),
  };
}
