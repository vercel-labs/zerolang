/**
 * Non-platform-ABI empirical patch contract extraction and verification for Phase 2 native
 * binary patching (`src/foreign/patch-contract.ts`).
 *
 * Never assumes the platform ABI (`SysV` / `AAPCS64`) holds at an arbitrary target function
 * (which may be compiled under LTO, `-fipa-ra`, `fastcc`, or a Rust/Go internal ABI):
 *   1. Extracts the empirical contract directly from the target binary's original bytes:
 *      effective clobber set, return instruction kind, stack frame depth, non-stack memory
 *      writes, flag writes, and upper-vector lane cleanliness.
 *   2. Verifies the replacement satisfies:
 *      - `Clobbers(new) ⊆ Clobbers(orig) ∪ explicit_clobber_assumption`
 *      - exact return instruction ABI match (`ret` vs `ret imm16` vs `retaa`/`retab`)
 *      - `MaxStack(new) <= MaxStack(orig)`
 *      - x86-64 `vzeroupper` executed on every path from any 256/512-bit vector write to `ret`
 *      - `Writes(new) ⊆ Writes(orig)` (no new non-stack memory stores)
 *      - `Flags(new) ⊆ Flags(orig)` unless explicitly authorized
 *   3. Validates explicit `clobber_assumption` and `--struct-bounds` contracts fail-closed and
 *      emits an explicit `assumptions` ledger for every check report and apply receipt.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson, type JsonObject } from "../catalog/json.ts";
import { analyzeClobbers, defaultAbiForArchId, type ClobberAbiId } from "../verify/clobbers.ts";
import { decodeOne as decodeOneX64 } from "../verify/decode-x64.ts";
import { ptrVal, type ForeignAbiVerifyContext, type RegionState, type RegVal } from "../verify/domain.ts";
import { foreignAbiSpecFor, foreignSignatureArgCount, isForeignAbiId } from "./abi.ts";
import { computeGuaranteedEntryStackBytes } from "./eh-frame-cfa.ts";
import type { ForeignTargetId } from "./subject.ts";
import {
  MAX_CONTRACT_JUSTIFICATION_CHARS,
  MIN_CONTRACT_JUSTIFICATION_CHARS,
  type NativePatchArgContract,
  type NativePatchClobberAssumption,
  type NativePatchClobberBasis,
  type NativePatchStructAlign,
  type NativePatchStructBoundAccess,
  type NativePatchStructBoundParam,
  type NativePatchStructBounds,
} from "./native-patch-manifest.ts";

export const MAX_STRUCT_BOUNDS_PARAMS = 8;
export const MAX_STRUCT_BOUND_SIZE_BYTES = 16 * 1024 * 1024;
export const MAX_EXTRA_CLOBBER_REGS = 64;
/**
 * Hard cap on original target symbol byte size decoded during empirical contract extraction.
 * Local engineering choice (128 KiB): prevents multi-megabyte ELF symbols from triggering
 * millions of decoded-instruction allocations; symbols exceeding this cap fail closed (`patch-orig-too-large`).
 */
export const MAX_ORIG_CONTRACT_DECODE_BYTES = 131_072;
/**
 * Hard cap on decoded instruction count for the original target symbol during empirical
 * contract extraction (32,768 instructions = 128 KiB / 4 B); symbols exceeding this cap fail
 * closed (`patch-orig-too-large`).
 */
export const MAX_ORIG_CONTRACT_DECODE_INSNS = 32_768;

export type EmpiricalOrigContract = {
  orig_decoded: boolean;
  budget_exceeded: boolean;
  decode_reason: string | null;
  effective_clobbers: string[];
  callee_saved_restored: string[];
  return_kind: string | null;
  max_stack_bytes: number;
  writes_non_stack_memory: boolean;
  modifies_flags: boolean;
  modified_flags: string[];
  leaves_upper_vector_dirty: boolean;
};

export type EmpiricalContractSummary = {
  orig_decoded: boolean;
  orig_decode_reason: string | null;
  orig_clobbers: string[];
  new_clobbers: string[];
  extra_clobbers_used: string[];
  orig_return_kind: string | null;
  new_return_kind: string;
  orig_max_stack_bytes: number;
  new_max_stack_bytes: number;
  orig_writes_non_stack_memory: boolean;
  new_writes_non_stack_memory: boolean;
  orig_modifies_flags: boolean;
  new_modifies_flags: boolean;
  orig_flags_modified: string[];
  new_flags_modified: string[];
  vzeroupper_required: boolean;
  vzeroupper_satisfied: boolean;
};

export type EmpiricalContractCheckResult =
  | {
      ok: true;
      summary: EmpiricalContractSummary;
      assumptions: string[];
    }
  | {
      ok: false;
      code: string;
      message: string;
      offset?: number;
      bytes_hex?: string;
    };

export type ClobberAssumptionValidationResult =
  | { ok: true; normalized: NativePatchClobberAssumption }
  | { ok: false; code: string; message: string };

export type StructBoundsValidationResult =
  | { ok: true; normalized: NativePatchStructBounds }
  | { ok: false; code: string; message: string };

const X64_CALLEE_SAVED_FORBIDDEN: ReadonlySet<string> = new Set([
  "rbx", "rbp", "rsp", "r12", "r13", "r14", "r15",
]);

const ARM64_CALLEE_SAVED_FORBIDDEN: ReadonlySet<string> = new Set([
  "sp", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
]);

const X64_SYSV_ARG_REGS: ReadonlySet<string> = new Set([
  "rdi", "rsi", "rdx", "rcx", "r8", "r9",
]);

const ARM64_AAPCS64_ARG_REGS: ReadonlySet<string> = new Set([
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
]);

const VALID_X64_CLOBBER_REGS: ReadonlySet<string> = buildValidX64Regs();
const VALID_ARM64_CLOBBER_REGS: ReadonlySet<string> = buildValidArm64Regs();

export const ALL_X64_FLAGS: readonly string[] = ["af", "cf", "of", "pf", "sf", "zf"];
export const ALL_ARM64_FLAGS: readonly string[] = ["c", "n", "v", "z"];

function buildValidX64Regs(): ReadonlySet<string> {
  const s = new Set<string>([
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rflags", "af", "cf", "of", "pf", "sf", "zf",
  ]);
  for (let i = 0; i < 32; i++) {
    s.add("xmm" + String(i));
    s.add("ymm" + String(i));
    s.add("zmm" + String(i));
  }
  for (let i = 0; i < 8; i++) s.add("k" + String(i));
  return s;
}

function buildValidArm64Regs(): ReadonlySet<string> {
  const s = new Set<string>(["sp", "nzcv", "c", "n", "v", "z"]);
  for (let i = 0; i <= 30; i++) s.add("x" + String(i));
  for (let i = 0; i <= 31; i++) s.add("v" + String(i));
  return s;
}

function isAllowedAlign(n: number): n is NativePatchStructAlign {
  return n === 1 || n === 2 || n === 4 || n === 8 || n === 16 || n === 32 || n === 64;
}

function isClobberBasis(v: string): v is NativePatchClobberBasis {
  return (
    v === "stb-global-sysv-c-abi" ||
    v === "stb-global-aapcs64-c-abi" ||
    v === "verified-callers-dead"
  );
}

function isStructBoundAccess(v: string): v is NativePatchStructBoundAccess {
  return v === "read" || v === "read_write";
}

function mapAbiToClobberAbi(arch: ArchDescriptor, abiId: string | null): ClobberAbiId {
  if (abiId === "sysv" || abiId === "aapcs64" || abiId === "go-internal" || abiId === "go-abi0") {
    return abiId;
  }
  return defaultAbiForArchId(arch.id);
}

/**
 * Validates an explicit `clobber_assumption` against `target` and `targetBinding`.
 * Refuses callee-saved registers and refuses platform-ABI claims on non-`STB_GLOBAL` symbols
 * (which may use `-fipa-ra`, LTO custom calling conventions, or `fastcc`).
 */
export function validateClobberAssumption(
  raw: NativePatchClobberAssumption,
  target: ForeignTargetId,
  targetBinding: string,
): ClobberAssumptionValidationResult {
  if (!isClobberBasis(raw.basis)) {
    return {
      ok: false,
      code: "clobber-assumption-invalid",
      message: `unsupported clobber_assumption.basis "${String(raw.basis)}"`,
    };
  }
  if (raw.basis === "stb-global-sysv-c-abi" && target !== "linux-x86_64") {
    return {
      ok: false,
      code: "clobber-assumption-invalid",
      message: `clobber_assumption.basis "stb-global-sysv-c-abi" requires target "linux-x86_64"`,
    };
  }
  if (raw.basis === "stb-global-aapcs64-c-abi" && target !== "linux-aarch64") {
    return {
      ok: false,
      code: "clobber-assumption-invalid",
      message: `clobber_assumption.basis "stb-global-aapcs64-c-abi" requires target "linux-aarch64"`,
    };
  }
  if (
    (raw.basis === "stb-global-sysv-c-abi" || raw.basis === "stb-global-aapcs64-c-abi") &&
    targetBinding !== "global"
  ) {
    return {
      ok: false,
      code: "clobber-assumption-not-global",
      message: `clobber_assumption.basis "${raw.basis}" requires an STB_GLOBAL target symbol (found binding "${targetBinding}"); local/weak symbols may use -fipa-ra or custom LTO calling conventions`,
    };
  }
  const just = raw.justification.trim();
  if (just.length < MIN_CONTRACT_JUSTIFICATION_CHARS || just.length > MAX_CONTRACT_JUSTIFICATION_CHARS) {
    return {
      ok: false,
      code: "clobber-assumption-justification-required",
      message: `clobber_assumption.justification must be ${String(MIN_CONTRACT_JUSTIFICATION_CHARS)}..${String(MAX_CONTRACT_JUSTIFICATION_CHARS)} characters`,
    };
  }
  if (!Array.isArray(raw.extra_clobbers) || raw.extra_clobbers.length === 0) {
    return {
      ok: false,
      code: "clobber-assumption-invalid",
      message: "clobber_assumption.extra_clobbers must be a non-empty register list",
    };
  }
  if (raw.extra_clobbers.length > MAX_EXTRA_CLOBBER_REGS) {
    return {
      ok: false,
      code: "clobber-assumption-invalid",
      message: `clobber_assumption.extra_clobbers exceeds ${String(MAX_EXTRA_CLOBBER_REGS)} entries`,
    };
  }

  const validSet = target === "linux-aarch64" ? VALID_ARM64_CLOBBER_REGS : VALID_X64_CLOBBER_REGS;
  const forbiddenSet = target === "linux-aarch64" ? ARM64_CALLEE_SAVED_FORBIDDEN : X64_CALLEE_SAVED_FORBIDDEN;
  const seen = new Set<string>();
  const normalizedRegs: string[] = [];
  for (let i = 0; i < raw.extra_clobbers.length; i++) {
    const reg = (raw.extra_clobbers[i] as string).trim().toLowerCase();
    if (!validSet.has(reg)) {
      return {
        ok: false,
        code: "clobber-assumption-invalid",
        message: `clobber_assumption.extra_clobbers[${String(i)}] "${reg}" is not a valid register for ${target}`,
      };
    }
    if (forbiddenSet.has(reg)) {
      return {
        ok: false,
        code: "clobber-assumption-callee-saved",
        message: `clobber_assumption forbids clobbering callee-saved or stack register "${reg}" in a frameless leaf patch`,
      };
    }
    if (!seen.has(reg)) {
      seen.add(reg);
      normalizedRegs.push(reg);
    }
  }
  normalizedRegs.sort();

  return {
    ok: true,
    normalized: {
      basis: raw.basis,
      extra_clobbers: normalizedRegs,
      justification: just,
    },
  };
}

/**
 * Parses and strictly validates a `--struct-bounds <file.json>` JSON document (no extra keys).
 */
export function parseStructBoundsJson(text: string): { ok: true; bounds: NativePatchStructBounds } | { ok: false; code: string; message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "struct-bounds-invalid", message: `invalid struct-bounds JSON: ${parsed.message}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "struct-bounds-invalid", message: "struct-bounds must be a JSON object" };
  }
  return parseStructBoundsObject(root);
}

/** Strictly parses a `struct_bounds` JSON object (shared by CLI file loader and manifest parser). */
export function parseStructBoundsObject(
  root: JsonObject,
): { ok: true; bounds: NativePatchStructBounds } | { ok: false; code: string; message: string } {
  for (let i = 0; i < root.keys.length; i++) {
    const k = root.keys[i] as string;
    if (k !== "params" && k !== "justification") {
      return { ok: false, code: "struct-bounds-invalid", message: `unknown struct_bounds field "${k}"` };
    }
  }
  const justification = asString(objGet(root, "justification"));
  if (justification === null) {
    return {
      ok: false,
      code: "struct-bounds-justification-required",
      message: "struct_bounds requires a non-empty justification string",
    };
  }
  const paramsArr = asArr(objGet(root, "params"));
  if (paramsArr === null || paramsArr.length === 0 || paramsArr.length > MAX_STRUCT_BOUNDS_PARAMS) {
    return {
      ok: false,
      code: "struct-bounds-invalid",
      message: `struct_bounds.params must be an array of 1..${String(MAX_STRUCT_BOUNDS_PARAMS)} entries`,
    };
  }
  const params: NativePatchStructBoundParam[] = [];
  for (let i = 0; i < paramsArr.length; i++) {
    const pObj = asObj(paramsArr[i] ?? null);
    if (pObj === null) {
      return { ok: false, code: "struct-bounds-invalid", message: `struct_bounds.params[${String(i)}] must be an object` };
    }
    for (let j = 0; j < pObj.keys.length; j++) {
      const pk = pObj.keys[j] as string;
      if (pk !== "reg" && pk !== "size" && pk !== "access" && pk !== "align") {
        return {
          ok: false,
          code: "struct-bounds-invalid",
          message: `unknown field "${pk}" in struct_bounds.params[${String(i)}]`,
        };
      }
    }
    const reg = asString(objGet(pObj, "reg"));
    const size = asSafeInt(objGet(pObj, "size"));
    const access = asString(objGet(pObj, "access"));
    const alignRaw = objGet(pObj, "align");
    if (reg === null || size === null || access === null || !isStructBoundAccess(access)) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `struct_bounds.params[${String(i)}] requires valid reg, size, and access ("read" | "read_write")`,
      };
    }
    let align: NativePatchStructAlign = 1;
    if (alignRaw !== null && alignRaw !== undefined) {
      const alignNum = asSafeInt(alignRaw);
      if (alignNum === null || !isAllowedAlign(alignNum)) {
        return {
          ok: false,
          code: "struct-bounds-invalid",
          message: `struct_bounds.params[${String(i)}].align must be 1, 2, 4, 8, 16, 32, or 64`,
        };
      }
      align = alignNum;
    }
    params.push({ reg: reg.trim().toLowerCase(), size, access, align });
  }
  return { ok: true, bounds: { params, justification } };
}

/**
 * Validates `struct_bounds` against `target` and `argContract` (ensuring no duplicate or
 * conflicting argument register ownership and bounded byte spans).
 */
export function validateStructBounds(
  raw: NativePatchStructBounds,
  target: ForeignTargetId,
  abiArg: string | null,
  argContract: NativePatchArgContract,
): StructBoundsValidationResult {
  const just = raw.justification.trim();
  if (just.length < MIN_CONTRACT_JUSTIFICATION_CHARS || just.length > MAX_CONTRACT_JUSTIFICATION_CHARS) {
    return {
      ok: false,
      code: "struct-bounds-justification-required",
      message: `struct_bounds.justification must be ${String(MIN_CONTRACT_JUSTIFICATION_CHARS)}..${String(MAX_CONTRACT_JUSTIFICATION_CHARS)} characters`,
    };
  }
  if (!Array.isArray(raw.params) || raw.params.length === 0 || raw.params.length > MAX_STRUCT_BOUNDS_PARAMS) {
    return {
      ok: false,
      code: "struct-bounds-invalid",
      message: `struct_bounds.params must contain 1..${String(MAX_STRUCT_BOUNDS_PARAMS)} entries`,
    };
  }
  const effectiveAbiRaw = abiArg ?? (target === "linux-aarch64" ? "aapcs64" : "sysv");
  if (!isForeignAbiId(effectiveAbiRaw)) {
    return {
      ok: false,
      code: "unsupported-foreign-abi",
      message: `unknown ABI "${effectiveAbiRaw}" for struct_bounds validation`,
    };
  }
  const abiSpec = foreignAbiSpecFor(effectiveAbiRaw, target);
  if (abiSpec === null) {
    return {
      ok: false,
      code: "unsupported-foreign-abi",
      message: `ABI "${effectiveAbiRaw}" is not valid for target "${target}"`,
    };
  }
  if (abiSpec.stackOnlyArgs || abiSpec.argRegs.length === 0) {
    return {
      ok: false,
      code: "struct-bounds-invalid",
      message: `ABI "${abiSpec.id}" passes arguments on the stack; register struct_bounds are not supported`,
    };
  }
  const argRegSet = new Set<string>(abiSpec.argRegs);
  // Argument registers already claimed by an explicit buffer contract cannot be double-assigned.
  const reservedByArgContract = new Set<string>();
  if (argContract.kind !== "opaque-ints") {
    const reservedCount = foreignSignatureArgCount(argContract.kind);
    const limit = Math.min(reservedCount, abiSpec.argRegs.length);
    for (let k = 0; k < limit; k++) {
      reservedByArgContract.add(abiSpec.argRegs[k] as string);
    }
  }

  const seen = new Set<string>();
  const normalized: NativePatchStructBoundParam[] = [];
  for (let i = 0; i < raw.params.length; i++) {
    const p = raw.params[i]!;
    const reg = p.reg.trim().toLowerCase();
    if (!argRegSet.has(reg)) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `struct_bounds.params[${String(i)}].reg "${reg}" is not a valid argument register for ${target} ABI "${abiSpec.id}"`,
      };
    }
    if (seen.has(reg)) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `duplicate register "${reg}" in struct_bounds.params`,
      };
    }
    if (reservedByArgContract.has(reg)) {
      return {
        ok: false,
        code: "struct-bounds-arg-conflict",
        message: `struct_bounds register "${reg}" conflicts with arg_contract "${argContract.kind}"`,
      };
    }
    if (!Number.isInteger(p.size) || p.size <= 0 || p.size > MAX_STRUCT_BOUND_SIZE_BYTES) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `struct_bounds.params[${String(i)}].size must be an integer in 1..${String(MAX_STRUCT_BOUND_SIZE_BYTES)}`,
      };
    }
    if (!isStructBoundAccess(p.access)) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `struct_bounds.params[${String(i)}].access must be "read" or "read_write"`,
      };
    }
    const align: NativePatchStructAlign = p.align !== undefined ? p.align : 1;
    if (!isAllowedAlign(align)) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `struct_bounds.params[${String(i)}].align must be 1, 2, 4, 8, 16, 32, or 64`,
      };
    }
    seen.add(reg);
    normalized.push({ reg, size: p.size, access: p.access, align });
  }
  normalized.sort((a, b) => (a.reg < b.reg ? -1 : a.reg > b.reg ? 1 : 0));
  return { ok: true, normalized: { params: normalized, justification: just } };
}

/**
 * Returns a cloned `ForeignAbiVerifyContext` augmented with validated fixed-size struct pointer
 * regions so `verifyLeaf` enforces exact `[0, size)` bounds and `read`/`read_write` access.
 */
export function applyStructBoundsToVerifyContext(
  base: ForeignAbiVerifyContext,
  structBounds: NativePatchStructBounds | null,
): ForeignAbiVerifyContext {
  if (structBounds === null) return base;
  const entryRegs = new Map<string, RegVal>();
  if (base.entryRegs !== undefined) {
    for (const [k, v] of base.entryRegs.entries()) {
      entryRegs.set(k, v);
    }
  }
  const entryRegions: RegionState[] =
    base.entryRegions !== undefined
      ? base.entryRegions.map((r) => ({ ...r, drivers: r.drivers.slice() }))
      : [];

  for (let i = 0; i < structBounds.params.length; i++) {
    const p = structBounds.params[i]!;
    const regionId = "struct_" + p.reg;
    const writable = p.access === "read_write";
    entryRegions.push({
      id: regionId,
      lenLo: p.size,
      lenHi: p.size,
      writable,
      related: false,
      drivers: [],
      baseAlign: p.align ?? 1,
    });
    entryRegs.set(p.reg, ptrVal(0, 0, 0, regionId, false));
  }

  return {
    abiId: base.abiId,
    target: base.target,
    signatureId: base.signatureId,
    preservedRegs: base.preservedRegs,
    entryStackResidue: base.entryStackResidue,
    requireXmm15ZeroAtRet: base.requireXmm15ZeroAtRet,
    callerStack: base.callerStack,
    entryRegs,
    entryRegions,
    lenLo: base.lenLo,
    lenHi: base.lenHi,
    lenReg: base.lenReg,
  };
}

function isRetInsn(insn: DecodedInsn): boolean {
  return (
    insn.branchKind === "ret" ||
    insn.opClass === "ret" ||
    insn.opName === "ret" ||
    insn.opName === "retaa" ||
    insn.opName === "retab"
  );
}

function classifyReturnInsn(arch: ArchDescriptor, insn: DecodedInsn): string | null {
  if (!isRetInsn(insn)) return null;
  if (arch.id === "linux-aarch64") {
    const name = insn.opName.toLowerCase();
    if (name === "retaa" || name === "retab") return name;
    const reg = insn.srcReg !== null ? insn.srcReg.toLowerCase() : "x30";
    return "ret-" + reg;
  }
  if (insn.immediate !== null && insn.immediate !== 0) {
    return "ret-imm:" + String(insn.immediate);
  }
  return "ret";
}

function extractUniformReturnKind(arch: ArchDescriptor, insns: readonly DecodedInsn[]): { kind: string | null; mixed: boolean } {
  let found: string | null = null;
  for (let i = 0; i < insns.length; i++) {
    const rk = classifyReturnInsn(arch, insns[i]!);
    if (rk === null) continue;
    if (found === null) {
      found = rk;
    } else if (found !== rk) {
      return { kind: null, mixed: true };
    }
  }
  return { kind: found, mixed: false };
}

function establishesFramePointer(arch: ArchDescriptor, insns: readonly DecodedInsn[]): boolean {
  const fpReg = arch.id === "linux-aarch64" ? "x29" : "rbp";
  const spReg = arch.id === "linux-aarch64" ? "sp" : "rsp";
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === fpReg) {
      if (insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === spReg) return true;
      for (let r = 0; r < insn.readsRegs.length; r++) {
        if (archNormalizeReg(arch, insn.readsRegs[r] as string) === spReg) return true;
      }
    }
  }
  return false;
}

function hasNonStackMemoryWrite(arch: ArchDescriptor, insns: readonly DecodedInsn[]): boolean {
  const spReg = arch.id === "linux-aarch64" ? "sp" : "rsp";
  const fpReg = arch.id === "linux-aarch64" ? "x29" : "rbp";
  const hasFp = establishesFramePointer(arch, insns);
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (
      insn.opClass === "string" &&
      (insn.opName.startsWith("movs") ||
        insn.opName.startsWith("stos") ||
        (!insn.opName.startsWith("cmps") && !insn.opName.startsWith("scas") && !insn.opName.startsWith("lods")))
    ) {
      return true;
    }
    for (let m = 0; m < insn.memAccess.length; m++) {
      const acc = insn.memAccess[m]!;
      if (acc.kind !== "write" && acc.kind !== "readwrite") continue;
      if (acc.base === null) return true;
      const baseNorm = archNormalizeReg(arch, acc.base);
      if (baseNorm === spReg) continue;
      // Only treat `[rbp - disp]` / `[x29 - disp]` without index as local stack spill when a
      // frame pointer was established; otherwise any write through rbp/x29 is non-stack memory.
      if (hasFp && baseNorm === fpReg && acc.index === null && acc.disp < 0) continue;
      return true;
    }
  }
  return false;
}

function isUpperVectorWriteInsn(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  if (arch.id !== "linux-x86_64") return false;
  if (insn.opName === "vzeroupper" || insn.opName === "vzeroall") return false;
  if (insn.dstReg !== null && (insn.dstReg.startsWith("ymm") || insn.dstReg.startsWith("zmm"))) {
    return true;
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const w = insn.writesRegs[i] as string;
    if (w.startsWith("ymm") || w.startsWith("zmm")) return true;
  }
  return false;
}

function isVzeroClearInsn(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  if (arch.id !== "linux-x86_64") return false;
  return insn.opName === "vzeroupper" || insn.opName === "vzeroall";
}

/**
 * Forward CFG dataflow analysis over `insns` checking whether any path writes a 256-bit `ymm*`
 * or 512-bit `zmm*` vector register and reaches any `ret` instruction without an intervening
 * `vzeroupper` / `vzeroall`.
 */
function analyzeVzeroupperHygiene(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
): { required: boolean; dirtyAtRetOffset: number | null; dirtyAtRetHex: string | null } {
  if (arch.id !== "linux-x86_64" || insns.length === 0) {
    return { required: false, dirtyAtRetOffset: null, dirtyAtRetHex: null };
  }
  let anyUpperWrite = false;
  const offToIdx = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    offToIdx.set(insn.offset, i);
    if (isUpperVectorWriteInsn(arch, insn)) anyUpperWrite = true;
  }
  if (!anyUpperWrite) {
    return { required: false, dirtyAtRetOffset: null, dirtyAtRetHex: null };
  }

  // Forward reachability over `(idx, dirty)` pairs (at most `2 * insns.length` states).
  const seenClean = new Uint8Array(insns.length);
  const seenDirty = new Uint8Array(insns.length);
  const queueIdx: number[] = [0];
  const queueDirty: number[] = [0];
  seenClean[0] = 1;
  let head = 0;

  while (head < queueIdx.length) {
    const idx = queueIdx[head] as number;
    const inDirty = queueDirty[head] === 1;
    head += 1;

    const insn = insns[idx]!;
    let outDirty = inDirty;
    if (isVzeroClearInsn(arch, insn)) {
      outDirty = false;
    } else if (isUpperVectorWriteInsn(arch, insn)) {
      outDirty = true;
    }

    if (isRetInsn(insn)) {
      if (outDirty) {
        return {
          required: true,
          dirtyAtRetOffset: insn.offset,
          dirtyAtRetHex: insn.bytesHex,
        };
      }
      continue;
    }

    const pushState = (nextIdx: number, nextDirty: boolean): void => {
      if (nextIdx < 0 || nextIdx >= insns.length) return;
      if (nextDirty) {
        if (seenDirty[nextIdx] === 0) {
          seenDirty[nextIdx] = 1;
          queueIdx.push(nextIdx);
          queueDirty.push(1);
        }
      } else {
        if (seenClean[nextIdx] === 0) {
          seenClean[nextIdx] = 1;
          queueIdx.push(nextIdx);
          queueDirty.push(0);
        }
      }
    };

    if (insn.branchKind === "jmp") {
      if (insn.branchTarget !== null) {
        const tgt = offToIdx.get(insn.branchTarget);
        if (tgt !== undefined) pushState(tgt, outDirty);
      }
      continue;
    }
    if (insn.branchKind === "jcc") {
      if (insn.branchTarget !== null) {
        const tgt = offToIdx.get(insn.branchTarget);
        if (tgt !== undefined) pushState(tgt, outDirty);
      }
      pushState(idx + 1, outDirty);
      continue;
    }
    pushState(idx + 1, outDirty);
  }

  return { required: true, dirtyAtRetOffset: null, dirtyAtRetHex: null };
}

function isZeroRegName(arch: ArchDescriptor, norm: string): boolean {
  return arch.id === "linux-aarch64" && (norm === "xzr" || norm === "wzr");
}

function isVexEncodedInsn(insn: DecodedInsn): boolean {
  if (insn.formKey !== undefined && insn.formKey.startsWith("vex:")) return true;
  const h = insn.bytesHex.toLowerCase();
  return h.startsWith("c4") || h.startsWith("c5");
}

function isEvexEncodedInsn(insn: DecodedInsn): boolean {
  if (insn.formKey !== undefined && insn.formKey.startsWith("evex:")) return true;
  return insn.bytesHex.toLowerCase().startsWith("62");
}

function extractLaneExactWrites(arch: ArchDescriptor, insns: readonly DecodedInsn[]): string[] {
  const spName = arch.id === "linux-aarch64" ? "sp" : "rsp";
  const out = new Set<string>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    // `vzeroupper` zeroes ONLY upper bits 255:128 of ymm0..ymm15 and preserves low xmm0..xmm15.
    // Model it with distinct `ymmN_upper` tokens so an original `vzeroupper` never grants
    // permission to overwrite low 128-bit XMM lanes.
    if (arch.id === "linux-x86_64" && insn.opName === "vzeroupper") {
      for (let v = 0; v < 16; v++) out.add("ymm" + String(v) + "_upper");
      continue;
    }
    const isVex = arch.id === "linux-x86_64" && isVexEncodedInsn(insn);
    const isEvex = arch.id === "linux-x86_64" && isEvexEncodedInsn(insn);
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const n = archNormalizeReg(arch, insn.writesRegs[w] as string);
      if (n !== spName && !isZeroRegName(arch, n)) {
        out.add(n);
        // VEX-128 writes to `xmmN` implicitly zero upper bits 255:128 (`ymmN_upper`), whereas
        // legacy SSE writes preserve upper lanes; EVEX-128/256 writes also zero `zmmN_upper`.
        if ((isVex || isEvex) && n.startsWith("xmm")) {
          const idx = n.slice(3);
          out.add("ymm" + idx + "_upper");
          if (isEvex) out.add("zmm" + idx + "_upper");
        } else if (isEvex && n.startsWith("ymm")) {
          const idx = n.slice(3);
          out.add("zmm" + idx + "_upper");
        }
      }
    }
  }
  const arr: string[] = [];
  for (const r of out) arr.push(r);
  arr.sort();
  return arr;
}

/**
 * Finds registers saved on the stack before their first modification in `orig` (regardless of
 * whether the selected platform ABI classifies them as callee-saved or caller-saved, so
 * `-fipa-ra` / custom-ABI saves like `push r11; ...; pop r11` are never mistaken for
 * permitted clobbers).
 */
function findOrigEntrySavedRegs(arch: ArchDescriptor, insns: readonly DecodedInsn[]): ReadonlySet<string> {
  const spName = arch.id === "linux-aarch64" ? "sp" : "rsp";
  const modified = new Set<string>();
  const savedAtEntry = new Set<string>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    // Check if this instruction saves an unmodified register to a stack slot (`push`, `mov [rsp+d], reg`,
    // AArch64 `stp`/`str` to `[sp, ...]`).
    let writesToSpSlot = false;
    for (let m = 0; m < insn.memAccess.length; m++) {
      const acc = insn.memAccess[m]!;
      if (
        (acc.kind === "write" || acc.kind === "readwrite") &&
        acc.base !== null &&
        archNormalizeReg(arch, acc.base) === spName
      ) {
        writesToSpSlot = true;
        break;
      }
    }
    if (writesToSpSlot || insn.opName === "push") {
      for (let r = 0; r < insn.readsRegs.length; r++) {
        const rn = archNormalizeReg(arch, insn.readsRegs[r] as string);
        if (rn !== spName && !modified.has(rn)) {
          savedAtEntry.add(rn);
        }
      }
      if (insn.srcReg !== null) {
        const rn = archNormalizeReg(arch, insn.srcReg);
        if (rn !== spName && !modified.has(rn)) {
          savedAtEntry.add(rn);
        }
      }
      if (insn.srcReg2 !== null) {
        const rn = archNormalizeReg(arch, insn.srcReg2);
        if (rn !== spName && !modified.has(rn)) {
          savedAtEntry.add(rn);
        }
      }
    }

    for (let w = 0; w < insn.writesRegs.length; w++) {
      const wn = archNormalizeReg(arch, insn.writesRegs[w] as string);
      if (wn !== spName && !isZeroRegName(arch, wn)) modified.add(wn);
    }
  }
  return savedAtEntry;
}

function extractEffectiveClobbersFromInsns(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  calleeSavedTouched: readonly string[],
  calleeSavedRestored: readonly string[] | "unknown",
  isOriginal: boolean,
): { effective: string[]; restored: string[] } {
  const writes = extractLaneExactWrites(arch, insns);
  const excluded = new Set<string>();
  const restoredOut: string[] = [];
  if (calleeSavedRestored === "unknown") {
    if (isOriginal) {
      // Fail closed for `orig`: when exact per-path restoration of callee-saved registers is unknown
      // (e.g. multiple return paths in `orig`), do NOT assume `orig` clobbers them.
      for (let i = 0; i < calleeSavedTouched.length; i++) {
        excluded.add(calleeSavedTouched[i] as string);
      }
    }
    // For `new` (`isOriginal === false`), NEVER exclude unverified `"unknown"` registers;
    // only explicitly proven-restored callee-saved registers may be excluded.
  } else {
    for (let i = 0; i < calleeSavedRestored.length; i++) {
      const r = calleeSavedRestored[i] as string;
      excluded.add(r);
      restoredOut.push(r);
    }
  }
  if (isOriginal) {
    // Also exclude any register (even platform caller-saved!) that `orig` saves to the stack
    // before modifying, since `-fipa-ra` / custom ABIs may save & restore non-standard regs.
    const entrySaved = findOrigEntrySavedRegs(arch, insns);
    for (const r of entrySaved) {
      excluded.add(r);
      if (restoredOut.indexOf(r) < 0) restoredOut.push(r);
    }
  }
  const effective: string[] = [];
  for (let i = 0; i < writes.length; i++) {
    const r = writes[i] as string;
    if (!excluded.has(r)) effective.push(r);
  }
  effective.sort();
  restoredOut.sort();
  return { effective, restored: restoredOut };
}

function isRegCoveredByAllowed(arch: ArchDescriptor, reg: string, allowed: ReadonlySet<string>): boolean {
  if (allowed.has(reg)) return true;
  if (arch.id === "linux-x86_64") {
    if (reg.endsWith("_upper") && reg.startsWith("zmm")) {
      const idx = reg.slice(3, reg.length - 6);
      if (allowed.has("zmm" + idx)) return true;
    } else if (reg.endsWith("_upper") && reg.startsWith("ymm")) {
      const idx = reg.slice(3, reg.length - 6);
      if (allowed.has("ymm" + idx) || allowed.has("zmm" + idx)) return true;
    } else if (reg.startsWith("xmm")) {
      const idx = reg.slice(3);
      // Low 128-bit XMM lane is covered ONLY by full xmmN / ymmN / zmmN — NEVER by ymmN_upper/zmmN_upper!
      if (allowed.has("ymm" + idx) || allowed.has("zmm" + idx)) return true;
    } else if (reg.startsWith("ymm")) {
      const idx = reg.slice(3);
      if (allowed.has("zmm" + idx)) return true;
    }
  }
  return false;
}

const X64_TRAILING_NOPS: readonly (readonly number[])[] = [
  [0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
  [0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
  [0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
  [0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
  [0x0f, 0x1f, 0x44, 0x00, 0x00],
  [0x0f, 0x1f, 0x40, 0x00],
  [0x0f, 0x1f, 0x00],
  [0x66, 0x90],
  [0x90],
  [0xcc],
];

function trimTrailingX64Padding(bytes: readonly number[]): number {
  let end = bytes.length;
  let changed = true;
  while (changed && end > 0) {
    changed = false;
    for (let p = 0; p < X64_TRAILING_NOPS.length; p++) {
      const pat = X64_TRAILING_NOPS[p]!;
      if (end >= pat.length) {
        let match = true;
        for (let k = 0; k < pat.length; k++) {
          if (bytes[end - pat.length + k] !== pat[k]) {
            match = false;
            break;
          }
        }
        if (match) {
          end -= pat.length;
          changed = true;
          break;
        }
      }
    }
  }
  return end;
}

function detectUndecodableReturnKind(arch: ArchDescriptor, origBytes: readonly number[]): string {
  if (arch.id === "linux-x86_64") {
    const len = origBytes.length;
    if (len === 0) return "unknown";
    // 1. Decode exact instruction boundaries from offset 0 before inspecting any trailing bytes
    //    so a `ret imm16` (`c2 lo hi`) whose immediate bytes look like padding (e.g. `0x90` / `0xcc`
    //    in `ret 0x90c3`, `ret 0xccc3`, `ret 0xcc00`, `ret 0x9000`) is never truncated.
    let off = 0;
    let sawPlainRet = false;
    let sawNonPlainRet: string | null = null;
    let lostSync = false;
    while (off < len) {
      const b0 = origBytes[off] as number;
      if (b0 === 0xc2) {
        if (off + 2 >= len) return "unknown";
        const imm = ((origBytes[off + 1] as number) | ((origBytes[off + 2] as number) << 8)) >>> 0;
        if (imm === 0) sawPlainRet = true;
        else sawNonPlainRet = "ret-imm:" + String(imm);
        off += 3;
        continue;
      }
      if (b0 === 0xca) {
        if (off + 2 >= len) return "unknown";
        sawNonPlainRet = "retf-imm";
        off += 3;
        continue;
      }
      if (b0 === 0xcb) {
        sawNonPlainRet = "retf";
        off += 1;
        continue;
      }
      // After seeing a return instruction, trailing alignment NOP / INT3 padding is valid only
      // at true instruction boundaries.
      if ((sawPlainRet || sawNonPlainRet !== null) && (b0 === 0x90 || b0 === 0xcc)) {
        off += 1;
        continue;
      }
      const dec = decodeOneX64(origBytes, off);
      if ("ok" in dec) {
        // Also recognize standard multi-byte alignment NOPs only after a decoded return boundary.
        if (sawPlainRet || sawNonPlainRet !== null) {
          let matchedNopLen = 0;
          for (let p = 0; p < X64_TRAILING_NOPS.length; p++) {
            const pat = X64_TRAILING_NOPS[p]!;
            if (off + pat.length <= len) {
              let match = true;
              for (let k = 0; k < pat.length; k++) {
                if (origBytes[off + k] !== pat[k]) {
                  match = false;
                  break;
                }
              }
              if (match) {
                matchedNopLen = pat.length;
                break;
              }
            }
          }
          if (matchedNopLen > 0) {
            off += matchedNopLen;
            continue;
          }
        }
        lostSync = true;
        break;
      }
      if (isRetInsn(dec)) sawPlainRet = true;
      off += dec.length;
    }

    if (sawNonPlainRet !== null) {
      return sawPlainRet ? "mixed" : sawNonPlainRet;
    }

    if (!lostSync) {
      return sawPlainRet ? "ret" : "unknown";
    }

    // 2. Instruction-boundary sync was lost at `off` due to an undecodable opcode. Fail closed on
    //    any ambiguity: if ANY byte in `[off, len)` could be a non-plain return opcode (`0xc2`
    //    ret imm16, `0xca` retf imm16, `0xcb` retf), refuse immediately without stripping bytes!
    for (let k = off; k < len; k++) {
      const b = origBytes[k] as number;
      if (b === 0xc2 || b === 0xca || b === 0xcb) {
        return "unknown";
      }
    }
    // With zero non-plain return opcodes in `[off, len)`, require the untrimmed tail (or tail
    // after unambiguous `0x90`/`0xcc` padding with no `0xc2` present) to end with plain `0xc3`.
    const trimmedEnd = trimTrailingX64Padding(origBytes);
    if (trimmedEnd > off && origBytes[trimmedEnd - 1] === 0xc3) {
      return "ret";
    }
    return "unknown";
  }

  // AArch64: fixed 4-byte instructions; scan all words for `retaa` (`0xd65f0bff`), `retab`
  // (`0xd65f0fff`), and plain `ret` (`(w & 0xfffffc1f) >>> 0 === 0xd65f0000`).
  if (origBytes.length < 4 || origBytes.length % 4 !== 0) return "unknown";
  let end = origBytes.length;
  while (end >= 4) {
    const w =
      (((origBytes[end - 4] as number) |
        ((origBytes[end - 3] as number) << 8) |
        ((origBytes[end - 2] as number) << 16) |
        ((origBytes[end - 1] as number) << 24)) >>> 0);
    if (w === 0xd503201f || w === 0xd4200000) {
      end -= 4;
    } else {
      break;
    }
  }
  if (end < 4) return "unknown";
  let found: string | null = null;
  for (let i = 0; i < end; i += 4) {
    const w =
      (((origBytes[i] as number) |
        ((origBytes[i + 1] as number) << 8) |
        ((origBytes[i + 2] as number) << 16) |
        ((origBytes[i + 3] as number) << 24)) >>> 0);
    let rk: string | null = null;
    if (w === 0xd65f0bff) rk = "retaa";
    else if (w === 0xd65f0fff) rk = "retab";
    else if (w === 0xd65f03c0) rk = "ret-x30";
    else if (((w & 0xfffffc1f) >>> 0) === 0xd65f0000) {
      // Non-x30 RET Xn (n !== 30): preserve exact return register so a plain RET X30 replacement
      // fails closed with patch-return-abi-mismatch.
      const rn = (w >>> 5) & 0x1f;
      rk = rn === 31 ? "ret-xzr" : "ret-x" + String(rn);
    }
    if (rk !== null) {
      if (found === null) found = rk;
      else if (found !== rk) return "mixed";
    }
  }
  return found ?? "unknown";
}

/**
 * Extracts the empirical contract observed directly from `origBytes` (with zero platform-ABI
 * assumptions). If `origBytes` cannot be decoded completely, falls back fail-closed to an empty
 * observed clobber set so the replacement cannot invent permissions without explicit assumptions.
 */
function isX64Operand64Bit(insn: DecodedInsn): boolean {
  if (insn.opName === "shld" || insn.opName === "shrd") {
    return insn.opWidth === 64;
  }
  if (insn.dstReg !== null) {
    const r = insn.dstReg.toLowerCase();
    return (
      r === "rax" || r === "rbx" || r === "rcx" || r === "rdx" ||
      r === "rsi" || r === "rdi" || r === "rbp" || r === "rsp" ||
      r === "r8" || r === "r9" || r === "r10" || r === "r11" ||
      r === "r12" || r === "r13" || r === "r14" || r === "r15"
    );
  }
  // Memory operand (e.g. `shl dword ptr [rdi], 32` -> width 4 vs `shl qword ptr [rdi], 32` -> width 8).
  if (insn.memAccess.length > 0) {
    return insn.memAccess[0]!.width === 8;
  }
  return false;
}

/**
 * Returns the exact architectural status flags modified by `insn`.
 * Asymmetric for soundness:
 *   - For `orig` (`isOriginal = true`), omits flags that are architecturally preserved or only
 *     conditionally modified (e.g. `inc`/`dec` preserve `cf`; shifts/rotates with count masked
 *     to 0 or register count `cl` leave flags unchanged) so `new` is never granted permission
 *     to clobber a preserved flag.
 *   - For `new` (`isOriginal = false`), includes every flag modified or left undefined by `insn`
 *     (failing closed to all status flags for any unrecognized flag-modifying mnemonic).
 */
export function extractInsnModifiedFlags(arch: ArchDescriptor, insn: DecodedInsn, isOriginal: boolean): readonly string[] {
  const op = insn.opName.toLowerCase();

  if (arch.id === "linux-x86_64") {
    // Handle x86-64 shifts/rotates BEFORE `flagEffect === "none"` because `decodeGroup2`
    // (`shl`/`shr`/`sar`/`rol`/`ror`) leaves `flagEffect` at its default `"none"` and `opWidth` at 64.
    if (op === "rol" || op === "ror" || op === "rcl" || op === "rcr") {
      const is64 = isX64Operand64Bit(insn);
      const mask = is64 ? 63 : 31;
      if (insn.shiftCountKind === "imm") {
        if (insn.immediate === null) return isOriginal ? [] : ["cf", "of"];
        const eff = insn.immediate & mask;
        if (eff === 0) return [];
        if ((op === "rcl" || op === "rcr") && insn.opWidth === 8 && eff % 9 === 0) return [];
        if ((op === "rcl" || op === "rcr") && insn.opWidth === 16 && eff % 17 === 0) return [];
        if (isOriginal) {
          // For count !== 1, OF is architecturally undefined (only count === 1 deterministically sets OF).
          return eff === 1 ? ["cf", "of"] : ["cf"];
        }
        return ["cf", "of"];
      }
      if (insn.shiftCountKind === "reg") {
        return isOriginal ? [] : ["cf", "of"];
      }
      return ["cf", "of"];
    }
    if (op === "shl" || op === "sal" || op === "shr" || op === "sar" || op === "shld" || op === "shrd") {
      const is64 = isX64Operand64Bit(insn);
      const mask = is64 ? 63 : 31;
      if (insn.shiftCountKind === "imm") {
        if (insn.immediate === null) return isOriginal ? [] : ALL_X64_FLAGS;
        const eff = insn.immediate & mask;
        if (eff === 0) return [];
        return ALL_X64_FLAGS;
      }
      if (insn.shiftCountKind === "reg") {
        return isOriginal ? [] : ALL_X64_FLAGS;
      }
      return ALL_X64_FLAGS;
    }
    if (op === "pushfq" || op === "pushf") {
      return [];
    }
    if (op === "popfq" || op === "popf") {
      // In `orig`, `popfq` restores saved flags (handled in CFG clearing below); in `new`, it overwrites all flags.
      return isOriginal ? [] : ALL_X64_FLAGS;
    }
  }

  if (insn.flagEffect === "none") return [];

  if (arch.id === "linux-aarch64") {
    if (op === "setf8" || op === "setf16") {
      return ["n", "v", "z"]; // preserves C
    }
    if (
      op === "adds" || op === "subs" || op === "adcs" || op === "sbcs" ||
      op === "cmp" || op === "cmn" || op === "ccmp" || op === "ccmn" ||
      op === "ands" || op === "bics" || op === "tst" ||
      op === "fcmp" || op === "fcmpe" || op === "fccmp" || op === "fccmpe" ||
      op === "ngcs" || op === "negs" || op === "rmif"
    ) {
      return ALL_ARM64_FLAGS;
    }
    return isOriginal ? [] : ALL_ARM64_FLAGS;
  }

  // linux-x86_64
  if (op === "inc" || op === "dec" || op === "lock inc" || op === "lock dec") {
    // INC / DEC modify OF, SF, ZF, AF, PF and strictly PRESERVE CF!
    return ["af", "of", "pf", "sf", "zf"];
  }
  if (op === "clc" || op === "stc" || op === "cmc" || op === "adcx") {
    return ["cf"];
  }
  if (op === "adox") {
    return ["of"];
  }
  if (op === "bt" || op === "bts" || op === "btr" || op === "btc") {
    // BT* sets CF, leaves OF/SF/AF/PF undefined, and preserves ZF.
    return isOriginal ? ["cf"] : ["af", "cf", "of", "pf", "sf"];
  }
  if (op === "cmpxchg8b" || op === "cmpxchg16b") {
    return ["zf"];
  }
  if (op === "bsf" || op === "bsr") {
    return isOriginal ? ["zf"] : ALL_X64_FLAGS;
  }
  if (op === "tzcnt" || op === "lzcnt") {
    return isOriginal ? ["cf", "zf"] : ALL_X64_FLAGS;
  }
  if (op === "mul" || op === "imul") {
    return isOriginal ? ["cf", "of"] : ALL_X64_FLAGS;
  }
  if (op === "div" || op === "idiv") {
    return isOriginal ? [] : ALL_X64_FLAGS;
  }
  if (
    op === "add" || op === "adc" || op === "sub" || op === "sbb" ||
    op === "cmp" || op === "neg" || op === "xadd" || op === "cmpxchg" ||
    op === "and" || op === "or" || op === "xor" || op === "test" ||
    op === "andn" || op === "blsi" || op === "blsmsk" || op === "blsr" ||
    op === "bzhi" || op === "bextr" || op === "popcnt" ||
    op === "ptest" || op === "vptest" ||
    op === "ucomiss" || op === "ucomisd" || op === "comiss" || op === "comisd" ||
    op === "vucomiss" || op === "vucomisd" || op === "vcomiss" || op === "vcomisd" ||
    op.startsWith("cmps") || op.startsWith("scas")
  ) {
    return ALL_X64_FLAGS;
  }
  return isOriginal ? [] : ALL_X64_FLAGS;
}

/**
 * Computes the per-flag modified set for a decoded instruction sequence:
 *   - For `orig` (`isOriginal = true`): forward must-modify intersection across all reachable
 *     return paths (a flag is granted to `new` only if `orig` modifies it on every path to `ret`).
 *   - For `new` (`isOriginal = false`): union across all instructions (every flag `new` may touch).
 */
function extractModifiedFlags(arch: ArchDescriptor, insns: readonly DecodedInsn[], isOriginal: boolean): string[] {
  const allFlags = arch.id === "linux-aarch64" ? ALL_ARM64_FLAGS : ALL_X64_FLAGS;
  if (insns.length === 0) return [];

  if (!isOriginal) {
    const out = new Set<string>();
    for (let i = 0; i < insns.length; i++) {
      const fl = extractInsnModifiedFlags(arch, insns[i]!, false);
      for (let k = 0; k < fl.length; k++) out.add(fl[k] as string);
    }
    const arr: string[] = [];
    for (const f of out) arr.push(f);
    arr.sort();
    return arr;
  }

  // Forward dataflow intersection over bitmask of `allFlags` for `orig`.
  const allMask = (1 << allFlags.length) - 1;
  const flagBit = (f: string): number => {
    const idx = allFlags.indexOf(f);
    return idx >= 0 ? 1 << idx : 0;
  };
  const offToIdx = new Map<number, number>();
  const insnMask: number[] = new Array<number>(insns.length);
  const insnClearMask: number[] = new Array<number>(insns.length);
  const sahfMask = flagBit("sf") | flagBit("zf") | flagBit("af") | flagBit("pf") | flagBit("cf");
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i]!;
    offToIdx.set(ins.offset, i);
    const fl = extractInsnModifiedFlags(arch, ins, true);
    let m = 0;
    for (let k = 0; k < fl.length; k++) m |= flagBit(fl[k] as string);
    insnMask[i] = m;
    const op = ins.opName.toLowerCase();
    // Flag restoration (`popfq`/`popf` on x86-64, `sahf` for SF/ZF/AF/PF/CF, `msr` of NZCV on AArch64)
    // clears previously accumulated clobbered flags so `pushfq; <arith>; popfq; ret` grants ZERO
    // implicit flag clobbers for the arithmetic inside the save/restore wrapper.
    if (arch.id === "linux-x86_64" && (op === "popfq" || op === "popf")) {
      insnClearMask[i] = allMask;
    } else if (arch.id === "linux-x86_64" && op === "sahf") {
      insnClearMask[i] = sahfMask;
    } else if (arch.id === "linux-aarch64" && op === "msr") {
      insnClearMask[i] = allMask;
    } else {
      insnClearMask[i] = 0;
    }
  }

  const inMask = new Int32Array(insns.length);
  const visited = new Uint8Array(insns.length);
  for (let i = 0; i < insns.length; i++) inMask[i] = allMask;
  inMask[0] = 0;
  visited[0] = 1;
  const queue: number[] = [0];
  let qHead = 0;
  let retIntersect = allMask;
  let sawRet = false;

  while (qHead < queue.length) {
    const idx = queue[qHead] as number;
    qHead += 1;
    const insn = insns[idx]!;
    const outM = ((inMask[idx] as number) & ~(insnClearMask[idx] as number)) | (insnMask[idx] as number);

    if (isRetInsn(insn)) {
      retIntersect &= outM;
      sawRet = true;
      continue;
    }

    const pushEdge = (nextIdx: number): void => {
      if (nextIdx < 0 || nextIdx >= insns.length) return;
      if (visited[nextIdx] === 0) {
        visited[nextIdx] = 1;
        inMask[nextIdx] = outM;
        queue.push(nextIdx);
      } else {
        const merged = (inMask[nextIdx] as number) & outM;
        if (merged !== inMask[nextIdx]) {
          inMask[nextIdx] = merged;
          queue.push(nextIdx);
        }
      }
    };

    if (insn.branchKind === "jmp") {
      if (insn.branchTarget !== null) {
        const tgt = offToIdx.get(insn.branchTarget);
        if (tgt !== undefined) pushEdge(tgt);
      }
      continue;
    }
    if (insn.branchKind === "jcc") {
      if (insn.branchTarget !== null) {
        const tgt = offToIdx.get(insn.branchTarget);
        if (tgt !== undefined) pushEdge(tgt);
      }
      pushEdge(idx + 1);
      continue;
    }
    pushEdge(idx + 1);
  }

  if (!sawRet) return [];
  const res: string[] = [];
  for (let i = 0; i < allFlags.length; i++) {
    if ((retIntersect & (1 << i)) !== 0) res.push(allFlags[i] as string);
  }
  res.sort();
  return res;
}

function isFlagCoveredByAllowed(arch: ArchDescriptor, flag: string, allowed: ReadonlySet<string>): boolean {
  if (allowed.has(flag)) return true;
  const aggToken = arch.id === "linux-aarch64" ? "nzcv" : "rflags";
  return allowed.has(aggToken);
}

export function extractEmpiricalOrigContract(
  arch: ArchDescriptor,
  origBytes: readonly number[],
  abiId: string | null,
): EmpiricalOrigContract {
  if (origBytes.length > MAX_ORIG_CONTRACT_DECODE_BYTES) {
    return {
      orig_decoded: false,
      budget_exceeded: true,
      decode_reason: `original symbol is ${String(origBytes.length)} bytes, exceeding ${String(MAX_ORIG_CONTRACT_DECODE_BYTES)}-byte empirical decode cap`,
      effective_clobbers: [],
      callee_saved_restored: [],
      return_kind: null,
      max_stack_bytes: 0,
      writes_non_stack_memory: false,
      modifies_flags: false,
      modified_flags: [],
      leaves_upper_vector_dirty: false,
    };
  }

  const decoded = decodeForArch(arch, origBytes, MAX_ORIG_CONTRACT_DECODE_BYTES);
  if (decoded.ok === false) {
    // Detect return-ABI variants even across trailing padding or interior undecodable blocks,
    // failing closed ("unknown" / "ret-imm:<N>" / "retaa" / "retab") when plain `ret` is not proven.
    const rawRetKind = detectUndecodableReturnKind(arch, origBytes);
    return {
      orig_decoded: false,
      budget_exceeded: false,
      decode_reason: `${decoded.code}: ${decoded.message}`,
      effective_clobbers: [],
      callee_saved_restored: [],
      return_kind: rawRetKind,
      max_stack_bytes: 0,
      writes_non_stack_memory: false,
      modifies_flags: false,
      modified_flags: [],
      leaves_upper_vector_dirty: false,
    };
  }

  if (decoded.insns.length > MAX_ORIG_CONTRACT_DECODE_INSNS) {
    return {
      orig_decoded: false,
      budget_exceeded: true,
      decode_reason: `original symbol decoded ${String(decoded.insns.length)} instructions, exceeding ${String(MAX_ORIG_CONTRACT_DECODE_INSNS)}-instruction empirical decode cap`,
      effective_clobbers: [],
      callee_saved_restored: [],
      return_kind: null,
      max_stack_bytes: 0,
      writes_non_stack_memory: false,
      modifies_flags: false,
      modified_flags: [],
      leaves_upper_vector_dirty: false,
    };
  }

  const clobberAbi = mapAbiToClobberAbi(arch, abiId);
  const report = analyzeClobbers(decoded.insns, arch, clobberAbi);
  const { effective, restored } = extractEffectiveClobbersFromInsns(
    arch,
    decoded.insns,
    report.callee_saved_touched,
    report.callee_saved_restored,
    true,
  );
  const retInfo = extractUniformReturnKind(arch, decoded.insns);
  const vzero = analyzeVzeroupperHygiene(arch, decoded.insns);
  const origFlags = extractModifiedFlags(arch, decoded.insns, true);

  const origMaxStackBytes =
    report.stack_bytes !== null
      ? report.stack_bytes
      : computeGuaranteedEntryStackBytes(arch, decoded.insns);

  return {
    orig_decoded: true,
    budget_exceeded: false,
    decode_reason: null,
    effective_clobbers: effective,
    callee_saved_restored: restored,
    return_kind: retInfo.mixed ? "mixed" : retInfo.kind,
    max_stack_bytes: origMaxStackBytes,
    writes_non_stack_memory: hasNonStackMemoryWrite(arch, decoded.insns),
    modifies_flags: origFlags.length > 0,
    modified_flags: origFlags,
    leaves_upper_vector_dirty: vzero.dirtyAtRetOffset !== null,
  };
}

export type VerifyEmpiricalContractInput = {
  arch: ArchDescriptor;
  origBytes: readonly number[];
  replacementInsns: readonly DecodedInsn[];
  replacementByteLength: number;
  replacementStackBytes: number;
  replacementProvenRestoredRegs?: readonly string[];
  abiId: string | null;
  argContract: NativePatchArgContract;
  clobberAssumption: NativePatchClobberAssumption | null;
  structBounds: NativePatchStructBounds | null;
};

/**
 * Verifies that the decoded replacement satisfies the empirical contract of `origBytes`
 * (plus any explicitly validated & recorded `clobber_assumption`), without assuming the
 * platform ABI. Shared by both `native-patch-check` and `native-patch-apply`.
 */
export function verifyEmpiricalPatchContract(
  input: VerifyEmpiricalContractInput,
): EmpiricalContractCheckResult {
  const { arch, origBytes, replacementInsns, replacementStackBytes, abiId } = input;
  const orig = extractEmpiricalOrigContract(arch, origBytes, abiId);
  if (orig.budget_exceeded) {
    return {
      ok: false,
      code: "patch-orig-too-large",
      message: orig.decode_reason ?? "original target symbol exceeds empirical contract decode budget",
    };
  }
  const clobberAbi = mapAbiToClobberAbi(arch, abiId);
  const newReport = analyzeClobbers(replacementInsns, arch, clobberAbi);

  // 1. Exact return instruction ABI match (`ret` vs `ret imm16` vs `retaa`/`retab`).
  const newRet = extractUniformReturnKind(arch, replacementInsns);
  if (newRet.mixed || newRet.kind === null) {
    return {
      ok: false,
      code: "patch-return-abi-mismatch",
      message: newRet.mixed
        ? "replacement mixes multiple return instruction kinds"
        : "replacement contains no return instruction",
    };
  }
  if (orig.return_kind !== null && orig.return_kind !== newRet.kind) {
    return {
      ok: false,
      code: "patch-return-abi-mismatch",
      message: `replacement return ABI "${newRet.kind}" does not match original function return ABI "${orig.return_kind}"`,
    };
  }

  // 2. Stack depth budget (`MaxStack(new) <= MaxStack(orig)`).
  if (replacementStackBytes > orig.max_stack_bytes) {
    return {
      ok: false,
      code: "patch-stack-exceeds-orig",
      message: `replacement stack usage (${String(replacementStackBytes)} B) exceeds original observed stack depth (${String(orig.max_stack_bytes)} B)`,
    };
  }

  // 3. x86-64 `vzeroupper` hygiene on every path from any 256/512-bit vector write to `ret`.
  const vzero = analyzeVzeroupperHygiene(arch, replacementInsns);
  if (vzero.dirtyAtRetOffset !== null && !orig.leaves_upper_vector_dirty) {
    return {
      ok: false,
      code: "patch-missing-vzeroupper",
      message: `replacement writes 256/512-bit vector lanes and reaches ret at offset ${String(vzero.dirtyAtRetOffset)} without vzeroupper`,
      offset: vzero.dirtyAtRetOffset,
      bytes_hex: vzero.dirtyAtRetHex !== null ? vzero.dirtyAtRetHex : undefined,
    };
  }

  // 4. Register clobber subset: `Clobbers(new) ⊆ Clobbers(orig) ∪ clobber_assumption.extra_clobbers`.
  //    Exclude ONLY ABI callee-saved registers proven saved and restored on every path with their
  //    entry value live at every exit (never exclude caller-saved registers or registers whose
  //    preservation is not independently backed by ABI callee-saved restoration).
  const effectiveAbiId =
    abiId !== null && isForeignAbiId(abiId)
      ? abiId
      : arch.id === "linux-aarch64"
        ? "aapcs64"
        : "sysv";
  const abiSpecForClobber = foreignAbiSpecFor(effectiveAbiId, arch.id);
  const abiPreservedSet = new Set<string>(abiSpecForClobber !== null ? abiSpecForClobber.preservedRegs : []);
  const touchedCalleeSavedSet = new Set<string>(newReport.callee_saved_touched);

  let effectiveNewRestored: readonly string[] | "unknown" = newReport.callee_saved_restored;
  if (input.replacementProvenRestoredRegs !== undefined && input.replacementProvenRestoredRegs.length > 0) {
    const concreteReportRestored =
      newReport.callee_saved_restored !== "unknown"
        ? new Set<string>(newReport.callee_saved_restored)
        : null;
    const verifiedRestored: string[] = [];
    for (let i = 0; i < input.replacementProvenRestoredRegs.length; i++) {
      const r = input.replacementProvenRestoredRegs[i] as string;
      if (!abiPreservedSet.has(r) || !touchedCalleeSavedSet.has(r)) continue;
      if (concreteReportRestored !== null && !concreteReportRestored.has(r)) continue;
      if (verifiedRestored.indexOf(r) < 0) verifiedRestored.push(r);
    }
    verifiedRestored.sort();
    effectiveNewRestored = verifiedRestored;
  }
  const newEffective = extractEffectiveClobbersFromInsns(
    arch,
    replacementInsns,
    newReport.callee_saved_touched,
    effectiveNewRestored,
    false,
  ).effective;

  const origClobberSet = new Set<string>(orig.effective_clobbers);
  const allowedSet = new Set<string>(orig.effective_clobbers);
  if (input.clobberAssumption !== null) {
    for (let i = 0; i < input.clobberAssumption.extra_clobbers.length; i++) {
      allowedSet.add(input.clobberAssumption.extra_clobbers[i] as string);
    }
  }

  const disallowedClobbers: string[] = [];
  const extraClobbersUsed: string[] = [];
  for (let i = 0; i < newEffective.length; i++) {
    const r = newEffective[i] as string;
    if (!isRegCoveredByAllowed(arch, r, allowedSet)) {
      disallowedClobbers.push(r);
    } else if (!isRegCoveredByAllowed(arch, r, origClobberSet)) {
      extraClobbersUsed.push(r);
    }
  }
  if (disallowedClobbers.length > 0) {
    const basisNote = orig.orig_decoded
      ? `original observed clobbers=[${orig.effective_clobbers.join(",")}]`
      : `original could not be decoded (${orig.decode_reason ?? "unknown"}); conservative observed clobbers=[]`;
    return {
      ok: false,
      code: "patch-extra-clobber",
      message: `replacement clobbers register(s) [${disallowedClobbers.join(", ")}] not clobbered by original (${basisNote}); declare an explicit justified clobber_assumption or eliminate the extra clobber`,
    };
  }

  // 5. Per-flag preservation (`cf/zf/sf/of/pf/af` on x86-64; `n/z/c/v` on AArch64):
  //    every flag modified by `new` MUST be modified on every path of `orig` OR explicitly
  //    authorized (individually, e.g. `"cf"`, or via `"rflags"` / `"nzcv"`) in `clobber_assumption`.
  const newFlags = extractModifiedFlags(arch, replacementInsns, false);
  const origFlagSet = new Set<string>(orig.modified_flags);
  const allowedFlagSet = new Set<string>(orig.modified_flags);
  if (input.clobberAssumption !== null) {
    for (let i = 0; i < input.clobberAssumption.extra_clobbers.length; i++) {
      allowedFlagSet.add(input.clobberAssumption.extra_clobbers[i] as string);
    }
  }
  const disallowedFlags: string[] = [];
  for (let i = 0; i < newFlags.length; i++) {
    const f = newFlags[i] as string;
    if (!isFlagCoveredByAllowed(arch, f, allowedFlagSet)) {
      disallowedFlags.push(f);
    } else if (!origFlagSet.has(f)) {
      extraClobbersUsed.push(f);
    }
  }
  if (disallowedFlags.length > 0) {
    const aggToken = arch.id === "linux-aarch64" ? "nzcv" : "rflags";
    return {
      ok: false,
      code: "patch-extra-flag-clobber",
      message: `replacement modifies status flag(s) [${disallowedFlags.join(", ")}] not unconditionally modified by original ([${orig.modified_flags.join(",")}]); declare [${disallowedFlags.join(", ")}] (or "${aggToken}") in clobber_assumption or preserve them`,
    };
  }

  // 6. Memory-write subset: `Writes(new) ⊆ Writes(orig)` (no new non-stack memory stores).
  const newWritesMem = hasNonStackMemoryWrite(arch, replacementInsns);
  if (newWritesMem && !orig.writes_non_stack_memory) {
    return {
      ok: false,
      code: "patch-extra-memory-write",
      message: "replacement performs a non-stack memory write whereas original performs none",
    };
  }

  extraClobbersUsed.sort();

  // 7. Build explicit, human- and machine-auditable `assumptions` ledger.
  const assumptions: string[] = [];
  if (orig.orig_decoded) {
    assumptions.push("orig_contract:empirical");
  } else {
    assumptions.push(`orig_contract:undecodable-conservative(${orig.decode_reason ?? "unknown"})`);
  }
  if (input.argContract.kind === "opaque-ints") {
    assumptions.push("arg_contract:opaque-ints");
  } else {
    assumptions.push(`arg_contract:${input.argContract.kind}: ${input.argContract.justification}`);
  }
  if (input.clobberAssumption !== null) {
    assumptions.push(
      `clobber_assumption:${input.clobberAssumption.basis} extra=[${input.clobberAssumption.extra_clobbers.join(",")}]: ${input.clobberAssumption.justification}`,
    );
  }
  if (input.structBounds !== null) {
    const desc = input.structBounds.params
      .map((p) => `${p.reg}:${String(p.size)}:${p.access}`)
      .join(",");
    assumptions.push(`struct_bounds:[${desc}]: ${input.structBounds.justification}`);
  }

  return {
    ok: true,
    summary: {
      orig_decoded: orig.orig_decoded,
      orig_decode_reason: orig.decode_reason,
      orig_clobbers: orig.effective_clobbers,
      new_clobbers: newEffective,
      extra_clobbers_used: extraClobbersUsed,
      orig_return_kind: orig.return_kind,
      new_return_kind: newRet.kind,
      orig_max_stack_bytes: orig.max_stack_bytes,
      new_max_stack_bytes: replacementStackBytes,
      orig_writes_non_stack_memory: orig.writes_non_stack_memory,
      new_writes_non_stack_memory: newWritesMem,
      orig_modifies_flags: orig.modifies_flags,
      new_modifies_flags: newFlags.length > 0,
      orig_flags_modified: orig.modified_flags,
      new_flags_modified: newFlags,
      vzeroupper_required: vzero.required,
      vzeroupper_satisfied: vzero.dirtyAtRetOffset === null,
    },
    assumptions,
  };
}
