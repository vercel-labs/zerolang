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
import { ptrVal, type ForeignAbiVerifyContext, type RegionState, type RegVal } from "../verify/domain.ts";
import type { ForeignTargetId } from "./subject.ts";
import {
  MAX_CONTRACT_JUSTIFICATION_CHARS,
  MIN_CONTRACT_JUSTIFICATION_CHARS,
  type NativePatchArgContract,
  type NativePatchClobberAssumption,
  type NativePatchClobberBasis,
  type NativePatchStructBoundAccess,
  type NativePatchStructBoundParam,
  type NativePatchStructBounds,
} from "./native-patch-manifest.ts";

export const MAX_STRUCT_BOUNDS_PARAMS = 8;
export const MAX_STRUCT_BOUND_SIZE_BYTES = 65_536;
export const MAX_EXTRA_CLOBBER_REGS = 64;

export type EmpiricalOrigContract = {
  orig_decoded: boolean;
  decode_reason: string | null;
  effective_clobbers: string[];
  callee_saved_restored: string[];
  return_kind: string | null;
  max_stack_bytes: number;
  writes_non_stack_memory: boolean;
  modifies_flags: boolean;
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

function buildValidX64Regs(): ReadonlySet<string> {
  const s = new Set<string>([
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rflags",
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
  const s = new Set<string>(["sp", "nzcv"]);
  for (let i = 0; i <= 30; i++) s.add("x" + String(i));
  for (let i = 0; i <= 31; i++) s.add("v" + String(i));
  return s;
}

function isAllowedAlign(n: number): n is 1 | 2 | 4 | 8 | 16 {
  return n === 1 || n === 2 || n === 4 || n === 8 || n === 16;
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
    let align: 1 | 2 | 4 | 8 | 16 = 1;
    if (alignRaw !== null && alignRaw !== undefined) {
      const alignNum = asSafeInt(alignRaw);
      if (alignNum === null || !isAllowedAlign(alignNum)) {
        return {
          ok: false,
          code: "struct-bounds-invalid",
          message: `struct_bounds.params[${String(i)}].align must be 1, 2, 4, 8, or 16`,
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
  const argRegSet = target === "linux-aarch64" ? ARM64_AAPCS64_ARG_REGS : X64_SYSV_ARG_REGS;
  // Argument registers already claimed by an explicit buffer contract cannot be double-assigned.
  const reservedByArgContract = new Set<string>();
  if (argContract.kind !== "opaque-ints") {
    if (target === "linux-aarch64") {
      reservedByArgContract.add("x0");
      reservedByArgContract.add("x1");
      if (argContract.kind === "bytes-slice-to-u64") reservedByArgContract.add("x2");
    } else {
      reservedByArgContract.add("rdi");
      reservedByArgContract.add("rsi");
      if (argContract.kind === "bytes-slice-to-u64") reservedByArgContract.add("rdx");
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
        message: `struct_bounds.params[${String(i)}].reg "${reg}" is not a valid argument register for ${target}`,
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
    const align: 1 | 2 | 4 | 8 | 16 = p.align !== undefined ? p.align : 1;
    if (!isAllowedAlign(align)) {
      return {
        ok: false,
        code: "struct-bounds-invalid",
        message: `struct_bounds.params[${String(i)}].align must be 1, 2, 4, 8, or 16`,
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
    return "ret";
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

function extractEffectiveClobbersFromReport(
  writes: readonly string[],
  calleeSavedTouched: readonly string[],
  calleeSavedRestored: readonly string[] | "unknown",
): { effective: string[]; restored: string[] } {
  const excluded = new Set<string>();
  const restoredOut: string[] = [];
  if (calleeSavedRestored === "unknown") {
    // Fail closed: when exact per-path restoration of callee-saved registers is unknown
    // (e.g. multiple return paths in `orig`), do NOT assume `orig` clobbers them.
    for (let i = 0; i < calleeSavedTouched.length; i++) {
      excluded.add(calleeSavedTouched[i] as string);
    }
  } else {
    for (let i = 0; i < calleeSavedRestored.length; i++) {
      const r = calleeSavedRestored[i] as string;
      excluded.add(r);
      restoredOut.push(r);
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
    if (reg.startsWith("xmm")) {
      const idx = reg.slice(3);
      if (allowed.has("ymm" + idx) || allowed.has("zmm" + idx)) return true;
    } else if (reg.startsWith("ymm")) {
      const idx = reg.slice(3);
      if (allowed.has("zmm" + idx)) return true;
    }
  }
  return false;
}

/**
 * Extracts the empirical contract observed directly from `origBytes` (with zero platform-ABI
 * assumptions). If `origBytes` cannot be decoded completely, falls back fail-closed to an empty
 * observed clobber set so the replacement cannot invent permissions without explicit assumptions.
 */
export function extractEmpiricalOrigContract(
  arch: ArchDescriptor,
  origBytes: readonly number[],
  abiId: string | null,
): EmpiricalOrigContract {
  const decoded = decodeForArch(arch, origBytes, origBytes.length);
  if (decoded.ok === false) {
    // Still detect raw trailing return-ABI variants (`ret imm16`, `retaa`, `retab`) so return-ABI mismatches fail closed.
    let rawRetKind: string | null = null;
    if (arch.id === "linux-x86_64" && origBytes.length >= 3 && origBytes[origBytes.length - 3] === 0xc2) {
      const imm = ((origBytes[origBytes.length - 2] as number) | ((origBytes[origBytes.length - 1] as number) << 8)) >>> 0;
      if (imm !== 0) rawRetKind = "ret-imm:" + String(imm);
    } else if (arch.id === "linux-aarch64" && origBytes.length >= 4 && origBytes.length % 4 === 0) {
      const n = origBytes.length;
      const tailWord =
        (((origBytes[n - 4] as number) |
          ((origBytes[n - 3] as number) << 8) |
          ((origBytes[n - 2] as number) << 16) |
          ((origBytes[n - 1] as number) << 24)) >>> 0);
      if (tailWord === 0xd65f0bff) rawRetKind = "retaa";
      else if (tailWord === 0xd65f0fff) rawRetKind = "retab";
    }
    return {
      orig_decoded: false,
      decode_reason: `${decoded.code}: ${decoded.message}`,
      effective_clobbers: [],
      callee_saved_restored: [],
      return_kind: rawRetKind,
      max_stack_bytes: 0,
      writes_non_stack_memory: false,
      modifies_flags: false,
      leaves_upper_vector_dirty: false,
    };
  }

  const clobberAbi = mapAbiToClobberAbi(arch, abiId);
  const report = analyzeClobbers(decoded.insns, arch, clobberAbi);
  const { effective, restored } = extractEffectiveClobbersFromReport(
    report.writes,
    report.callee_saved_touched,
    report.callee_saved_restored,
  );
  const retInfo = extractUniformReturnKind(arch, decoded.insns);
  const vzero = analyzeVzeroupperHygiene(arch, decoded.insns);

  return {
    orig_decoded: true,
    decode_reason: null,
    effective_clobbers: effective,
    callee_saved_restored: restored,
    return_kind: retInfo.mixed ? "mixed" : retInfo.kind,
    max_stack_bytes: report.stack_bytes !== null ? report.stack_bytes : 0,
    writes_non_stack_memory: hasNonStackMemoryWrite(arch, decoded.insns),
    modifies_flags: report.flags_modified,
    leaves_upper_vector_dirty: vzero.dirtyAtRetOffset !== null,
  };
}

export type VerifyEmpiricalContractInput = {
  arch: ArchDescriptor;
  origBytes: readonly number[];
  replacementInsns: readonly DecodedInsn[];
  replacementByteLength: number;
  replacementStackBytes: number;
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
  const { arch, origBytes, replacementInsns, replacementByteLength, replacementStackBytes, abiId } = input;
  const orig = extractEmpiricalOrigContract(arch, origBytes, abiId);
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
  // Note: frameless leaf replacements have no stack frame so every register written by `new`
  // is effectively clobbered unless proven restored.
  const newEffective = extractEffectiveClobbersFromReport(
    newReport.writes,
    newReport.callee_saved_touched,
    newReport.callee_saved_restored,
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

  // 5. Flags preservation: if `orig` never modifies flags, `new` cannot clobber flags unless authorized.
  const flagToken = arch.id === "linux-aarch64" ? "nzcv" : "rflags";
  if (newReport.flags_modified && !orig.modifies_flags) {
    if (!allowedSet.has(flagToken)) {
      return {
        ok: false,
        code: "patch-extra-flag-clobber",
        message: `replacement modifies ${flagToken} whereas original does not; declare "${flagToken}" in clobber_assumption or preserve flags`,
      };
    }
    extraClobbersUsed.push(flagToken);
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
      new_modifies_flags: newReport.flags_modified,
      vzeroupper_required: vzero.required,
      vzeroupper_satisfied: vzero.dirtyAtRetOffset === null,
    },
    assumptions,
  };
}
