/**
 * Full WebAssembly 2.0 (Core + Fixed-Width SIMD) module and function-body validator.
 *
 * Validates raw `.wasm` binary bytes (via dual-decoder cross-check using `decode.ts`
 * and `oracle.ts`) or a decoded `WasmDecodedModule`. Enforces WebAssembly 2.0 typing,
 * polymorphic unreachable control flow, multi-value blocks, `br_table` target checks,
 * reference types and declared `ref.func` sets, DataCount requirements for bulk memory
 * segment ops, natural alignment bounds, and all 236 Fixed-Width SIMD (`0xfd`) opcodes
 * with lane and shuffle bounds.
 *
 * Optional profile policy enforcement checks target/profile SIMD permission, memory
 * limits, `memory.grow` permission, WASI/import policies, stack depth, local counts,
 * slot byte caps, and padded 5-byte LEB128 container layout.
 *
 * Nothing in this module executes, assembles, or rewrites WebAssembly bytes.
 */
import { createHash } from "node:crypto";

import { crossCheckWasmModule, type WasmDisagreement } from "./cross-check.ts";
import {
  decodeWasmModule,
  type WasmBlockType,
  type WasmDecodedCodeBody,
  type WasmDecodedModule,
  type WasmInsn,
} from "./decode.ts";
import { WASM_ORACLE_NAME } from "./oracle.ts";
import { wasmSlotSlackProblem } from "./slot.ts";
import type { BrowserHostImportSpec } from "./host-imports.ts";
import {
  isBrowserHostImportsProfile,
  isWasiProfile,
  resolveEffectiveAllowMemoryGrow,
  validateWasmImportForProfile,
  validateWasmMemoryLimits,
} from "./targets.ts";
import { normalizeWasiGrants, type WasiCapabilityGrant } from "./wasi.ts";
import {
  WASM64_SPEC_MAX_PAGES_HI,
  WASM64_SPEC_MAX_PAGES_LO,
  WASM_END_BYTE,
  WASM_MAX_MODULE_BYTES,
  WASM_UNPROFILED_MAX_MEMORIES,
  normalizeWasmFeatures,
  safeU64Pages,
  unsupportedWasmFeatureMessage,
  valTypeCode,
  type WasmFeatureSet,
  type WasmFuncType,
  type WasmLimits,
  type WasmProfile,
  type WasmValType,
} from "./types.ts";

/** Aggregate work budget across module validation to guarantee bounded validation time. */
export const WASM_MAX_VALIDATION_WORK = 4_000_000;

/** Maximum WebAssembly 1.0/2.0 32-bit linear memory pages (4 GiB / 64 KiB). */
export const WASM_SPEC_MAX_PAGES = 65536;

/** Maximum structured control nesting depth allowed by the validator. */
export const WASM_MAX_CONTROL_DEPTH = 1024;

const VAL_UNKNOWN = 0;
const VAL_I32 = 0x7f;
const VAL_I64 = 0x7e;
const VAL_F32 = 0x7d;
const VAL_F64 = 0x7c;
const VAL_V128 = 0x7b;
const VAL_FUNCREF = 0x70;
const VAL_EXTERNREF = 0x6f;

const EMPTY_TYPES: readonly number[] = [];
const SINGLE_I32: readonly number[] = [VAL_I32];
const SINGLE_I64: readonly number[] = [VAL_I64];
const SINGLE_F32: readonly number[] = [VAL_F32];
const SINGLE_F64: readonly number[] = [VAL_F64];
const SINGLE_V128: readonly number[] = [VAL_V128];
const SINGLE_FUNCREF: readonly number[] = [VAL_FUNCREF];
const SINGLE_EXTERNREF: readonly number[] = [VAL_EXTERNREF];

type FuncSig = {
  readonly params: readonly number[];
  readonly results: readonly number[];
  readonly resultsSigId: number;
};

const EMPTY_SIG: FuncSig = { params: EMPTY_TYPES, results: EMPTY_TYPES, resultsSigId: -1 };
const SINGLE_I32_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_I32, resultsSigId: -1 };
const SINGLE_I64_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_I64, resultsSigId: -1 };
const SINGLE_F32_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_F32, resultsSigId: -1 };
const SINGLE_F64_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_F64, resultsSigId: -1 };
const SINGLE_V128_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_V128, resultsSigId: -1 };
const SINGLE_FUNCREF_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_FUNCREF, resultsSigId: -1 };
const SINGLE_EXTERNREF_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_EXTERNREF, resultsSigId: -1 };

type GlobalSig = {
  type: number;
  mutable: boolean;
};

type TableSig = {
  elemType: number;
};

type CtrlFrame = {
  opcode: number;
  startTypes: readonly number[];
  endTypes: readonly number[];
  height: number;
  unreachable: boolean;
};

export type WasmValidateOptions = {
  /** Optional profile enforcing target import, memory, SIMD, stack, local, and slot bounds. */
  profile?: WasmProfile | null;
  /** Allow Fixed-Width 128-bit SIMD (`v128` and `0xfd` prefix). Defaults to profile.simd or true. */
  simd?: boolean;
  /** Allow WebAssembly Memory64 (`0x04`/`0x05`/`0x07` limits and `i64` memory addressing). Defaults to profile.memory.addressType === "i64" (false when unprofiled). */
  memory64?: boolean;
  /** Allow WebAssembly threads & atomics (`0x03`/`0x07` shared memory and `0xfe` opcodes). Defaults to profile.threads === true (false when unprofiled). */
  threads?: boolean;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
  /** Opt in to statically bounded `memory.grow` on non-leaf, non-shared module profiles (refused on leaf & shared profiles). */
  allowBoundedMemoryGrow?: boolean;
  /** Opt in to LLVM-style non-shared memories without an explicit max limit when `memory.grow` is forbidden (`min <= profile.memory.maxPages`). */
  allowUnboundedMemory?: boolean;
  /** Optional operator-attested browser host imports (`wasm32-browser` / `wasm64-browser` only). */
  hostImports?: readonly BrowserHostImportSpec[];
  /** Optional explicit WASI preview1 capability grants (`fs-write`, `poll`; `wasm32-wasi` / `wasm64-wasi` only). */
  wasiGrants?: readonly WasiCapabilityGrant[];
  /** Require 5-byte padded LEB128 section and code-body size headers plus 0x00 slot slack. */
  requirePadded?: boolean;
  /** Maximum module byte size. Defaults to profile.maxModuleBytes or WASM_MAX_MODULE_BYTES. */
  maxModuleBytes?: number;
  /** Skip the dual-decoder cross-check (defaults to false). */
  skipOracle?: boolean;
};

export type WasmModuleFacts = {
  bytes: number;
  sha256: string;
  profile: string | null;
  types: number;
  imports: number;
  definedFuncs: number;
  tables: number;
  memories: number;
  globals: number;
  exports: number;
  elements: number;
  dataSegments: number;
  instructions: number;
  maxStackDepth: number;
  usesSimd: boolean;
  usesMemoryGrow: boolean;
  usesSharedMemory: boolean;
  usesAtomics: boolean;
  allPaddedSizes: boolean;
  /** Emitted only when the module contains `return_call` or `return_call_indirect`. */
  usesTailCalls?: true;
};

export type WasmValidateResult = {
  ok: boolean;
  code: string;
  message: string;
  section: string | null;
  funcIndex: number | null;
  offset: number | null;
  bytesHex: string | null;
  facts: WasmModuleFacts | null;
  oracle: {
    used: boolean;
    name: string | null;
    checked: number;
  };
  disagreements: WasmDisagreement[];
};

type ValidationFailure = {
  code: string;
  message: string;
  section: string;
  funcIndex: number | null;
  offset: number | null;
  bytesHex: string | null;
};

type MemSig = {
  readonly is64: boolean;
  readonly isShared: boolean;
  readonly hasExplicitMax: boolean;
};

type ValidatorCtx = {
  mod: WasmDecodedModule;
  types: FuncSig[];
  funcs: FuncSig[];
  globals: GlobalSig[];
  tables: TableSig[];
  memories: readonly MemSig[];
  hasProfile: boolean;
  dataCount: number;
  hasDataCount: boolean;
  elemCount: number;
  declaredFuncs: Set<number>;
  allowSimd: boolean;
  allowRelaxedSimd: boolean;
  allowWideArithmetic: boolean;
  allowThreads: boolean;
  allowMemoryGrow: boolean;
  maxStackDepthLimit: number | null;
  maxLocalsLimit: number | null;
  workRemaining: number;
  brTableSeen: Uint32Array;
  brTableStamp: number;
  totalInsns: number;
  peakStackDepth: number;
  usesSimd: boolean;
  usesMemoryGrow: boolean;
  usesAtomics: boolean;
  usesTailCalls: boolean;
};

function valTypeName(code: number): string {
  if (code === VAL_I32) return "i32";
  if (code === VAL_I64) return "i64";
  if (code === VAL_F32) return "f32";
  if (code === VAL_F64) return "f64";
  if (code === VAL_V128) return "v128";
  if (code === VAL_FUNCREF) return "funcref";
  if (code === VAL_EXTERNREF) return "externref";
  return "unknown";
}

function isRefType(t: number): boolean {
  return t === VAL_FUNCREF || t === VAL_EXTERNREF;
}

function isNumOrVecType(t: number): boolean {
  return (
    t === VAL_I32 ||
    t === VAL_I64 ||
    t === VAL_F32 ||
    t === VAL_F64 ||
    t === VAL_V128
  );
}

function singleResultSig(valType: number): FuncSig | null {
  if (valType === VAL_I32) return SINGLE_I32_SIG;
  if (valType === VAL_I64) return SINGLE_I64_SIG;
  if (valType === VAL_F32) return SINGLE_F32_SIG;
  if (valType === VAL_F64) return SINGLE_F64_SIG;
  if (valType === VAL_V128) return SINGLE_V128_SIG;
  if (valType === VAL_FUNCREF) return SINGLE_FUNCREF_SIG;
  if (valType === VAL_EXTERNREF) return SINGLE_EXTERNREF_SIG;
  return null;
}

function toFuncSig(ft: WasmFuncType, resultsIntern: Map<string, number>): FuncSig {
  let params: readonly number[] = EMPTY_TYPES;
  if (ft.params.length > 0) {
    const arr: number[] = [];
    for (let i = 0; i < ft.params.length; i++) {
      arr.push(valTypeCode(ft.params[i] as WasmValType));
    }
    params = arr;
  }
  let results: readonly number[] = EMPTY_TYPES;
  let resultsKey = "";
  if (ft.results.length > 0) {
    const arr: number[] = [];
    for (let i = 0; i < ft.results.length; i++) {
      const code = valTypeCode(ft.results[i] as WasmValType);
      arr.push(code);
    }
    results = arr;
    resultsKey = arr.join(",");
  }
  let resultsSigId = resultsIntern.get(resultsKey);
  if (resultsSigId === undefined) {
    resultsSigId = resultsIntern.size;
    resultsIntern.set(resultsKey, resultsSigId);
  }
  return { params, results, resultsSigId };
}

function typeListEqual(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function sha256Hex(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function u64Gt(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  const ah = aHi >>> 0;
  const bh = bHi >>> 0;
  if (ah !== bh) return ah > bh;
  return (aLo >>> 0) > (bLo >>> 0);
}

function resolveThreadsOption(
  options: WasmValidateOptions,
  profile: WasmProfile | null,
): { ok: true; allowThreads: boolean } | { ok: false; code: string; message: string } {
  const profileThreads = profile !== null && profile.threads === true;
  if (options.threads !== undefined && profile !== null && options.threads !== profileThreads) {
    return {
      ok: false,
      code: "wasm-profile-feature-conflict",
      message: `threads option (${String(options.threads)}) conflicts with profile ${profile.id} (threads=${String(profileThreads)})`,
    };
  }
  return { ok: true, allowThreads: options.threads ?? profileThreads };
}

function validateSpecMemoryLimits(
  lim: WasmLimits,
  allowMemory64: boolean,
  allowThreads: boolean,
  label: string,
): { ok: true } | { ok: false; code: string; message: string } {
  if (lim.shared === true) {
    if (!allowThreads) {
      return {
        ok: false,
        code: "wasm-invalid-limits",
        message: `${label}: shared memory limits require an explicit threads target, profile, or threads option`,
      };
    }
    if (lim.max === null) {
      return {
        ok: false,
        code: "wasm-invalid-limits",
        message: `${label}: shared memory must declare an explicit maximum`,
      };
    }
  }
  if (lim.memory64 === true) {
    if (!allowMemory64) {
      return {
        ok: false,
        code: "wasm-invalid-limits",
        message: `${label}: memory64 limits require an explicit wasm64 target or profile`,
      };
    }
    const minLo = lim.min >>> 0;
    const minHi = (lim.minHi ?? 0) >>> 0;
    if (u64Gt(minLo, minHi, WASM64_SPEC_MAX_PAGES_LO, WASM64_SPEC_MAX_PAGES_HI)) {
      return { ok: false, code: "memory-limit-invalid", message: `${label}: invalid memory64 limits` };
    }
    if (lim.max !== null) {
      const maxLo = lim.max >>> 0;
      const maxHi = (lim.maxHi ?? 0) >>> 0;
      if (
        u64Gt(maxLo, maxHi, WASM64_SPEC_MAX_PAGES_LO, WASM64_SPEC_MAX_PAGES_HI) ||
        u64Gt(minLo, minHi, maxLo, maxHi)
      ) {
        return { ok: false, code: "memory-limit-invalid", message: `${label}: invalid memory64 limits` };
      }
    }
    return { ok: true };
  }
  if (lim.min > WASM_SPEC_MAX_PAGES || (lim.max !== null && (lim.max > WASM_SPEC_MAX_PAGES || lim.min > lim.max))) {
    return { ok: false, code: "memory-limit-invalid", message: `${label}: invalid memory limits` };
  }
  return { ok: true };
}

function scalarMemSpec(op: number): { isStore: boolean; valType: number; maxAlign: number } {
  switch (op) {
    case 0x28: return { isStore: false, valType: VAL_I32, maxAlign: 2 };
    case 0x29: return { isStore: false, valType: VAL_I64, maxAlign: 3 };
    case 0x2a: return { isStore: false, valType: VAL_F32, maxAlign: 2 };
    case 0x2b: return { isStore: false, valType: VAL_F64, maxAlign: 3 };
    case 0x2c:
    case 0x2d: return { isStore: false, valType: VAL_I32, maxAlign: 0 };
    case 0x2e:
    case 0x2f: return { isStore: false, valType: VAL_I32, maxAlign: 1 };
    case 0x30:
    case 0x31: return { isStore: false, valType: VAL_I64, maxAlign: 0 };
    case 0x32:
    case 0x33: return { isStore: false, valType: VAL_I64, maxAlign: 1 };
    case 0x34:
    case 0x35: return { isStore: false, valType: VAL_I64, maxAlign: 2 };
    case 0x36: return { isStore: true, valType: VAL_I32, maxAlign: 2 };
    case 0x37: return { isStore: true, valType: VAL_I64, maxAlign: 3 };
    case 0x38: return { isStore: true, valType: VAL_F32, maxAlign: 2 };
    case 0x39: return { isStore: true, valType: VAL_F64, maxAlign: 3 };
    case 0x3a: return { isStore: true, valType: VAL_I32, maxAlign: 0 };
    case 0x3b: return { isStore: true, valType: VAL_I32, maxAlign: 1 };
    case 0x3c: return { isStore: true, valType: VAL_I64, maxAlign: 0 };
    case 0x3d: return { isStore: true, valType: VAL_I64, maxAlign: 1 };
    default: return { isStore: true, valType: VAL_I64, maxAlign: 2 }; // 0x3e i64.store32
  }
}

function simdMemMaxAlign(sub: number): number {
  if (sub === 0 || sub === 11) return 4;
  if ((sub >= 1 && sub <= 6) || sub === 10 || sub === 87 || sub === 91 || sub === 93) return 3;
  if (sub === 9 || sub === 86 || sub === 90 || sub === 92) return 2;
  if (sub === 8 || sub === 85 || sub === 89) return 1;
  return 0;
}

function simdLaneBound(sub: number): number {
  if (sub === 21 || sub === 22 || sub === 23 || sub === 84 || sub === 88) return 16;
  if (sub === 24 || sub === 25 || sub === 26 || sub === 85 || sub === 89) return 8;
  if (sub === 27 || sub === 28 || sub === 31 || sub === 32 || sub === 86 || sub === 90) return 4;
  if (sub === 29 || sub === 30 || sub === 33 || sub === 34 || sub === 87 || sub === 91) return 2;
  return 0;
}

function isSimdBinaryOp(sub: number): boolean {
  if (sub >= 35 && sub <= 76) return true;
  if (sub >= 78 && sub <= 81) return true;
  if (sub === 101 || sub === 102) return true;
  if (sub >= 110 && sub <= 115) return true;
  if ((sub >= 118 && sub <= 121) || sub === 123) return true;
  if (sub === 130 || sub === 133 || sub === 134) return true;
  if ((sub >= 142 && sub <= 147) || (sub >= 149 && sub <= 153) || (sub >= 155 && sub <= 159)) return true;
  if (sub === 174 || sub === 177 || (sub >= 181 && sub <= 186) || (sub >= 188 && sub <= 191)) return true;
  if (sub === 206 || sub === 209 || (sub >= 213 && sub <= 223)) return true;
  if (sub >= 228 && sub <= 235) return true;
  if (sub >= 240 && sub <= 247) return true;
  return false;
}

function isSimdUnaryOp(sub: number): boolean {
  if (sub === 77 || sub === 94 || sub === 95) return true;
  if (sub === 96 || sub === 97 || sub === 98) return true;
  if (sub >= 103 && sub <= 106) return true;
  if (sub === 116 || sub === 117 || sub === 122) return true;
  if (sub >= 124 && sub <= 129) return true;
  if (sub >= 135 && sub <= 138) return true;
  if (sub === 148) return true;
  if (sub === 160 || sub === 161) return true;
  if (sub >= 167 && sub <= 170) return true;
  if (sub === 192 || sub === 193) return true;
  if (sub >= 199 && sub <= 202) return true;
  if (sub === 224 || sub === 225 || sub === 227) return true;
  if (sub === 236 || sub === 237 || sub === 239) return true;
  if (sub >= 248 && sub <= 255) return true;
  return false;
}

function collectDeclaredFuncsFromExpr(expr: readonly WasmInsn[], out: Set<number>): void {
  for (let i = 0; i < expr.length; i++) {
    const insn = expr[i] as WasmInsn;
    if (insn.opcode === 0xd2 && insn.imm.kind === "u32") {
      out.add(insn.imm.value);
    }
  }
}

export type WasmConstExprGlobalSig = {
  readonly type: number;
  readonly mutable: boolean;
};

export function validateWasmConstExpr(
  expr: readonly WasmInsn[],
  expectedType: number,
  importedGlobals: readonly WasmConstExprGlobalSig[],
  totalFuncs: number,
  allowSimd: boolean,
  section: string,
  context: string,
): ValidationFailure | null {
  if (expr.length === 0) {
    return {
      code: "wasm-const-expr-invalid",
      message: `${context}: empty constant expression`,
      section,
      funcIndex: null,
      offset: null,
      bytesHex: null,
    };
  }
  const last = expr[expr.length - 1]!;
  if (last.opcode !== WASM_END_BYTE) {
    return {
      code: "wasm-const-expr-invalid",
      message: `${context}: constant expression missing closing end`,
      section,
      funcIndex: null,
      offset: last.offset,
      bytesHex: last.bytesHex,
    };
  }
  const stack: number[] = [];
  for (let i = 0; i < expr.length; i++) {
    const insn = expr[i] as WasmInsn;
    const op = insn.opcode;
    // The decoded expression includes its closing `end` (0x0b) as the final instruction.
    if (op === WASM_END_BYTE) {
      if (i !== expr.length - 1) {
        return {
          code: "wasm-const-expr-invalid",
          message: `${context}: unexpected end inside constant expression`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      break;
    }
    if (op === 0x41) {
      stack.push(VAL_I32);
    } else if (op === 0x42) {
      stack.push(VAL_I64);
    } else if (op === 0x43) {
      stack.push(VAL_F32);
    } else if (op === 0x44) {
      stack.push(VAL_F64);
    } else if (op === 0xfd && insn.subOpcode === 12) {
      if (!allowSimd) {
        return {
          code: "simd-disallowed",
          message: `${context}: v128.const is disallowed when SIMD is disabled`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      stack.push(VAL_V128);
    } else if (op === 0xd0 && insn.imm.kind === "reftype") {
      stack.push(valTypeCode(insn.imm.refType));
    } else if (op === 0xd2 && insn.imm.kind === "u32") {
      if (insn.imm.value >= totalFuncs) {
        return {
          code: "wasm-unknown-func",
          message: `${context}: ref.func index ${String(insn.imm.value)} out of range`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      stack.push(VAL_FUNCREF);
    } else if (op === 0x23 && insn.imm.kind === "u32") {
      const g = importedGlobals[insn.imm.value];
      if (g === undefined) {
        return {
          code: "wasm-const-expr-invalid",
          message: `${context}: global.get ${String(insn.imm.value)} in constant expression must reference an imported global`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      if (g.mutable) {
        return {
          code: "wasm-const-expr-invalid",
          message: `${context}: global.get ${String(insn.imm.value)} in constant expression must be immutable`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      stack.push(g.type);
    } else if (op === 0x6a || op === 0x6b || op === 0x6c) {
      if (stack.length < 2 || stack[stack.length - 1] !== VAL_I32 || stack[stack.length - 2] !== VAL_I32) {
        return {
          code: "wasm-type-mismatch",
          message: `${context}: i32 constant expression operand type mismatch`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      stack.pop();
    } else if (op === 0x7c || op === 0x7d || op === 0x7e) {
      if (stack.length < 2 || stack[stack.length - 1] !== VAL_I64 || stack[stack.length - 2] !== VAL_I64) {
        return {
          code: "wasm-type-mismatch",
          message: `${context}: i64 constant expression operand type mismatch`,
          section,
          funcIndex: null,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      stack.pop();
    } else {
      return {
        code: "wasm-const-expr-invalid",
        message: `${context}: disallowed instruction ${insn.mnemonic} in constant expression`,
        section,
        funcIndex: null,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
  }
  if (stack.length !== 1 || stack[0] !== expectedType) {
    const first = expr.length > 0 ? (expr[0] as WasmInsn) : null;
    const got = stack.length === 1 ? valTypeName(stack[0] as number) : `${String(stack.length)} values`;
    return {
      code: "wasm-type-mismatch",
      message: `${context}: constant expression type mismatch (expected ${valTypeName(expectedType)}, got ${got})`,
      section,
      funcIndex: null,
      offset: first === null ? null : first.offset,
      bytesHex: first === null ? null : first.bytesHex,
    };
  }
  return null;
}

/**
 * Evaluates a closed WebAssembly 2.0/3.0 `i32` constant expression (`i32.const`, `i32.add`,
 * `i32.sub`, `i32.mul`) modulo `2^32`. Returns `null` if the expression references any
 * imported global (`global.get`), uses unsupported ops, or does not leave a single `i32`.
 */
export function evalWasmConstExprI32(expr: readonly WasmInsn[]): number | null {
  if (expr.length === 0) return null;
  const stack: number[] = [];
  for (let i = 0; i < expr.length; i++) {
    const insn = expr[i]!;
    const op = insn.opcode;
    if (op === WASM_END_BYTE) {
      if (i !== expr.length - 1) return null;
      break;
    }
    if (op === 0x41 && insn.imm.kind === "i32") {
      stack.push(insn.imm.value >>> 0);
    } else if (op === 0x6a || op === 0x6b || op === 0x6c) {
      if (stack.length < 2) return null;
      const b = stack.pop()!;
      const a = stack.pop()!;
      if (op === 0x6a) stack.push((a + b) >>> 0);
      else if (op === 0x6b) stack.push((a - b) >>> 0);
      else stack.push(Math.imul(a, b) >>> 0);
    } else {
      return null;
    }
  }
  return stack.length === 1 ? (stack[0]! >>> 0) : null;
}

/**
 * Evaluates a closed WebAssembly 2.0/3.0 `i64` constant expression (`i64.const`, `i64.add`,
 * `i64.sub`, `i64.mul`) modulo `2^64` using exact 32-bit limbs (zero `BigInt`).
 */
export function evalWasmConstExprI64(expr: readonly WasmInsn[]): { readonly lo: number; readonly hi: number } | null {
  if (expr.length === 0) return null;
  const loStack: number[] = [];
  const hiStack: number[] = [];
  for (let i = 0; i < expr.length; i++) {
    const insn = expr[i]!;
    const op = insn.opcode;
    if (op === WASM_END_BYTE) {
      if (i !== expr.length - 1) return null;
      break;
    }
    if (op === 0x42 && insn.imm.kind === "i64") {
      loStack.push(insn.imm.lo >>> 0);
      hiStack.push(insn.imm.hi >>> 0);
    } else if (op === 0x7c || op === 0x7d || op === 0x7e) {
      if (loStack.length < 2) return null;
      const bLo = loStack.pop()!;
      const bHi = hiStack.pop()!;
      const aLo = loStack.pop()!;
      const aHi = hiStack.pop()!;
      if (op === 0x7c) {
        const loSum = aLo + bLo;
        const carry = loSum >= 0x100000000 ? 1 : 0;
        loStack.push(loSum >>> 0);
        hiStack.push((aHi + bHi + carry) >>> 0);
      } else if (op === 0x7d) {
        const borrow = aLo < bLo ? 1 : 0;
        loStack.push((aLo - bLo) >>> 0);
        hiStack.push((aHi - bHi - borrow) >>> 0);
      } else {
        const a0 = aLo & 0xffff;
        const a1 = (aLo >>> 16) & 0xffff;
        const b0 = bLo & 0xffff;
        const b1 = (bLo >>> 16) & 0xffff;
        const p00 = a0 * b0;
        const p01 = a0 * b1;
        const p10 = a1 * b0;
        const p11 = a1 * b1;
        const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
        const lo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
        const hiCarry = (mid >>> 16) + (p01 >>> 16) + (p10 >>> 16) + p11;
        const cross = (Math.imul(aLo, bHi) + Math.imul(aHi, bLo)) >>> 0;
        loStack.push(lo);
        hiStack.push((hiCarry + cross) >>> 0);
      }
    } else {
      return null;
    }
  }
  return loStack.length === 1 ? { lo: loStack[0]! >>> 0, hi: hiStack[0]! >>> 0 } : null;
}

/**
 * Evaluates a closed `funcref` element-initializer expression (`ref.func N` or `ref.null funcref`).
 * Returns `null` for non-constant or non-`funcref` expressions (such as `global.get`).
 */
export function evalWasmConstExprFuncref(
  expr: readonly WasmInsn[],
): { readonly kind: "func"; readonly funcIndex: number } | { readonly kind: "null" } | null {
  if (expr.length === 0) return null;
  if (expr.length > 2) return null;
  if (expr.length === 2 && expr[1]!.opcode !== WASM_END_BYTE) return null;
  const first = expr[0]!;
  if (first.opcode === 0xd2 && first.imm.kind === "u32") {
    return { kind: "func", funcIndex: first.imm.value };
  }
  if (first.opcode === 0xd0 && first.imm.kind === "reftype" && first.imm.refType === "funcref") {
    return { kind: "null" };
  }
  return null;
}

function validateConstExpr(
  expr: readonly WasmInsn[],
  expectedType: number,
  importedGlobals: readonly GlobalSig[],
  totalFuncs: number,
  allowSimd: boolean,
  section: string,
  context: string,
): ValidationFailure | null {
  return validateWasmConstExpr(expr, expectedType, importedGlobals, totalFuncs, allowSimd, section, context);
}

function buildLocalLookup(
  params: readonly number[],
  locals: WasmDecodedCodeBody["locals"],
): { total: number; runEnds: number[]; runTypes: number[]; overflow: boolean; hasV128: boolean } {
  const runEnds: number[] = [];
  const runTypes: number[] = [];
  let acc = params.length;
  let hasV128 = false;
  for (let i = 0; i < locals.length; i++) {
    const decl = locals[i]!;
    if (decl.valType === "v128") {
      hasV128 = true;
    }
    acc += decl.count;
    if (acc > 0xffffffff) {
      return { total: acc, runEnds, runTypes, overflow: true, hasV128 };
    }
    runEnds.push(acc);
    runTypes.push(valTypeCode(decl.valType));
  }
  return { total: acc, runEnds, runTypes, overflow: false, hasV128 };
}

function localTypeAt(
  params: readonly number[],
  runEnds: readonly number[],
  runTypes: readonly number[],
  total: number,
  index: number,
): number {
  if (index < 0 || index >= total) return -1;
  if (index < params.length) return params[index] as number;
  let lo = 0;
  let hi = runEnds.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (index < (runEnds[mid] as number)) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  return runTypes[lo] as number;
}

function resolveBlockTypes(types: readonly FuncSig[], bt: WasmBlockType, allowSimd: boolean): { ok: true; sig: FuncSig } | { ok: false; code: string; message: string } {
  if (bt.kind === "empty") {
    return { ok: true, sig: EMPTY_SIG };
  }
  if (bt.kind === "valtype") {
    if (bt.valType === "v128" && !allowSimd) {
      return { ok: false, code: "simd-disallowed", message: "v128 block result type is disallowed when SIMD is disabled" };
    }
    const sig = singleResultSig(valTypeCode(bt.valType));
    if (sig === null) {
      return { ok: false, code: "wasm-invalid-blocktype", message: `invalid block value type ${bt.valType}` };
    }
    return { ok: true, sig };
  }
  const sig = types[bt.typeIndex];
  if (sig === undefined) {
    return { ok: false, code: "wasm-unknown-type", message: `unknown block type index ${String(bt.typeIndex)}` };
  }
  return { ok: true, sig };
}

function validateCodeBody(ctx: ValidatorCtx, body: WasmDecodedCodeBody, typeIndex: number): ValidationFailure | null {
  const fnSig = ctx.types[typeIndex];
  if (fnSig === undefined) {
    return {
      code: "wasm-unknown-type",
      message: `function ${String(body.funcIndex)}: unknown type index ${String(typeIndex)}`,
      section: "code",
      funcIndex: body.funcIndex,
      offset: body.bodyOffset,
      bytesHex: null,
    };
  }

  const loc = buildLocalLookup(fnSig.params, body.locals);
  if (loc.overflow) {
    return {
      code: "wasm-locals-overflow",
      message: `function ${String(body.funcIndex)}: total locals exceed 2^32 - 1`,
      section: "code",
      funcIndex: body.funcIndex,
      offset: body.bodyOffset,
      bytesHex: null,
    };
  }
  if (loc.hasV128) {
    ctx.usesSimd = true;
    if (!ctx.allowSimd) {
      return {
        code: "simd-disallowed",
        message: `function ${String(body.funcIndex)}: v128 locals are disallowed when SIMD is disabled`,
        section: "code",
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
        bytesHex: null,
      };
    }
  }
  if (ctx.maxLocalsLimit !== null && loc.total > ctx.maxLocalsLimit) {
    return {
      code: "wasm-locals-limit",
      message: `function ${String(body.funcIndex)}: ${String(loc.total)} locals exceed profile limit of ${String(ctx.maxLocalsLimit)}`,
      section: "code",
      funcIndex: body.funcIndex,
      offset: body.bodyOffset,
      bytesHex: null,
    };
  }

  ctx.workRemaining -= 1 + body.locals.length;
  if (ctx.workRemaining < 0) {
    return {
      code: "wasm-validation-budget",
      message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
      section: "code",
      funcIndex: body.funcIndex,
      offset: body.bodyOffset,
      bytesHex: null,
    };
  }

  const valStack: number[] = [];
  const ctrlStack: CtrlFrame[] = [
    {
      opcode: 0x00,
      startTypes: EMPTY_TYPES,
      endTypes: fnSig.results,
      height: 0,
      unreachable: false,
    },
  ];

  let failure: ValidationFailure | null = null;

  const fail = (code: string, message: string, insn: WasmInsn | null): void => {
    if (failure === null) {
      failure = {
        code,
        message,
        section: "code",
        funcIndex: body.funcIndex,
        offset: insn === null ? body.bodyOffset : insn.offset,
        bytesHex: insn === null ? null : insn.bytesHex,
      };
    }
  };

  const chargeWork = (units: number, insn: WasmInsn): boolean => {
    ctx.workRemaining -= units;
    if (ctx.workRemaining < 0) {
      fail("wasm-validation-budget", `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`, insn);
      return false;
    }
    return true;
  };

  const topCtrl = (): CtrlFrame => ctrlStack[ctrlStack.length - 1] as CtrlFrame;

  const labelTypes = (frame: CtrlFrame): readonly number[] =>
    frame.opcode === 0x03 ? frame.startTypes : frame.endTypes;

  const trackStackPeak = (insn: WasmInsn): void => {
    if (valStack.length > ctx.peakStackDepth) {
      ctx.peakStackDepth = valStack.length;
    }
    if (ctx.maxStackDepthLimit !== null && valStack.length > ctx.maxStackDepthLimit) {
      fail(
        "wasm-stack-depth-limit",
        `operand stack depth ${String(valStack.length)} exceeds profile limit of ${String(ctx.maxStackDepthLimit)}`,
        insn,
      );
    }
  };

  const pushVal = (t: number, insn: WasmInsn): void => {
    valStack.push(t);
    trackStackPeak(insn);
  };

  const pushVals = (ts: readonly number[], insn: WasmInsn): void => {
    if (ts.length === 0) return;
    if (!chargeWork(ts.length, insn)) return;
    for (let i = 0; i < ts.length; i++) {
      valStack.push(ts[i] as number);
    }
    trackStackPeak(insn);
  };

  const popVal = (insn: WasmInsn): number => {
    const ctrl = topCtrl();
    if (valStack.length === ctrl.height) {
      if (ctrl.unreachable) return VAL_UNKNOWN;
      fail("wasm-type-mismatch", "type mismatch: operand stack underflow", insn);
      return VAL_UNKNOWN;
    }
    return valStack.pop() as number;
  };

  const popExpect = (expect: number, insn: WasmInsn): number => {
    const actual = popVal(insn);
    if (actual !== VAL_UNKNOWN && expect !== VAL_UNKNOWN && actual !== expect) {
      fail(
        "wasm-type-mismatch",
        `type mismatch: expected ${valTypeName(expect)}, got ${valTypeName(actual)}`,
        insn,
      );
      return VAL_UNKNOWN;
    }
    return actual === VAL_UNKNOWN ? expect : actual;
  };

  const popVals = (ts: readonly number[], insn: WasmInsn): void => {
    if (ts.length === 0) return;
    if (!chargeWork(ts.length, insn)) return;
    for (let i = ts.length - 1; i >= 0; i--) {
      popExpect(ts[i] as number, insn);
      if (failure !== null) return;
    }
  };

  const setUnreachable = (): void => {
    const ctrl = topCtrl();
    valStack.length = ctrl.height;
    ctrl.unreachable = true;
  };

  const validateSimdInsn = (insn: WasmInsn): void => {
    ctx.usesSimd = true;
    if (!ctx.allowSimd) {
      fail("simd-disallowed", `SIMD instruction ${insn.mnemonic} is disallowed by profile`, insn);
      return;
    }
    const sub = insn.subOpcode;
    if (sub === null) {
      fail("wasm-unknown-opcode", `missing 0xfd sub-opcode at offset ${String(insn.offset)}`, insn);
      return;
    }

    // Memory loads: (addrType) -> (v128)
    if ((sub >= 0 && sub <= 10) || sub === 92 || sub === 93) {
      if (insn.imm.kind !== "memarg") {
        fail("wasm-invalid-immediate", `expected memarg immediate for ${insn.mnemonic}`, insn);
        return;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        return;
      }
      const maxAlign = simdMemMaxAlign(sub);
      if (insn.imm.align > maxAlign) {
        fail("wasm-alignment-exceeded", `alignment ${String(insn.imm.align)} exceeds natural alignment ${String(maxAlign)} for ${insn.mnemonic}`, insn);
        return;
      }
      popExpect(mem.is64 ? VAL_I64 : VAL_I32, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // v128.store: (addrType, v128) -> ()
    if (sub === 11) {
      if (insn.imm.kind !== "memarg") {
        fail("wasm-invalid-immediate", "expected memarg immediate for v128.store", insn);
        return;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        return;
      }
      if (insn.imm.align > 4) {
        fail("wasm-alignment-exceeded", `alignment ${String(insn.imm.align)} exceeds natural alignment 4 for v128.store`, insn);
        return;
      }
      popExpect(VAL_V128, insn);
      popExpect(mem.is64 ? VAL_I64 : VAL_I32, insn);
      return;
    }

    // v128.load*_lane: (addrType, v128) -> (v128)
    if (sub >= 84 && sub <= 87) {
      if (insn.imm.kind !== "memarg_lane") {
        fail("wasm-invalid-immediate", `expected memarg_lane immediate for ${insn.mnemonic}`, insn);
        return;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        return;
      }
      const maxAlign = simdMemMaxAlign(sub);
      if (insn.imm.align > maxAlign) {
        fail("wasm-alignment-exceeded", `alignment ${String(insn.imm.align)} exceeds natural alignment ${String(maxAlign)} for ${insn.mnemonic}`, insn);
        return;
      }
      const maxLane = simdLaneBound(sub);
      if (insn.imm.lane < 0 || insn.imm.lane >= maxLane) {
        fail("wasm-invalid-lane", `lane index ${String(insn.imm.lane)} out of bounds (< ${String(maxLane)}) for ${insn.mnemonic}`, insn);
        return;
      }
      popExpect(VAL_V128, insn);
      popExpect(mem.is64 ? VAL_I64 : VAL_I32, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // v128.store*_lane: (addrType, v128) -> ()
    if (sub >= 88 && sub <= 91) {
      if (insn.imm.kind !== "memarg_lane") {
        fail("wasm-invalid-immediate", `expected memarg_lane immediate for ${insn.mnemonic}`, insn);
        return;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        return;
      }
      const maxAlign = simdMemMaxAlign(sub);
      if (insn.imm.align > maxAlign) {
        fail("wasm-alignment-exceeded", `alignment ${String(insn.imm.align)} exceeds natural alignment ${String(maxAlign)} for ${insn.mnemonic}`, insn);
        return;
      }
      const maxLane = simdLaneBound(sub);
      if (insn.imm.lane < 0 || insn.imm.lane >= maxLane) {
        fail("wasm-invalid-lane", `lane index ${String(insn.imm.lane)} out of bounds (< ${String(maxLane)}) for ${insn.mnemonic}`, insn);
        return;
      }
      popExpect(VAL_V128, insn);
      popExpect(mem.is64 ? VAL_I64 : VAL_I32, insn);
      return;
    }

    // v128.const: () -> (v128)
    if (sub === 12) {
      if (insn.imm.kind !== "v128" || insn.imm.bytes.length !== 16) {
        fail("wasm-invalid-immediate", "v128.const requires 16 immediate bytes", insn);
        return;
      }
      pushVal(VAL_V128, insn);
      return;
    }

    // i8x16.shuffle: (v128, v128) -> (v128) with 16 lane indices < 32
    if (sub === 13) {
      if (insn.imm.kind !== "shuffle" || insn.imm.lanes.length !== 16) {
        fail("wasm-invalid-immediate", "i8x16.shuffle requires 16 lane indices", insn);
        return;
      }
      for (let i = 0; i < 16; i++) {
        const lane = insn.imm.lanes[i] as number;
        if (lane < 0 || lane >= 32) {
          fail("wasm-invalid-lane", `i8x16.shuffle lane ${String(lane)} out of bounds (< 32)`, insn);
          return;
        }
      }
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // i8x16.swizzle: (v128, v128) -> (v128)
    if (sub === 14) {
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // Splats
    if (sub === 15 || sub === 16 || sub === 17) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }
    if (sub === 18) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }
    if (sub === 19) {
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }
    if (sub === 20) {
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // Extract / replace lane (21..34)
    if (sub >= 21 && sub <= 34) {
      if (insn.imm.kind !== "lane") {
        fail("wasm-invalid-immediate", `expected lane immediate for ${insn.mnemonic}`, insn);
        return;
      }
      const maxLane = simdLaneBound(sub);
      if (insn.imm.lane < 0 || insn.imm.lane >= maxLane) {
        fail("wasm-invalid-lane", `lane index ${String(insn.imm.lane)} out of bounds (< ${String(maxLane)}) for ${insn.mnemonic}`, insn);
        return;
      }
      if (sub === 21 || sub === 22 || sub === 24 || sub === 25 || sub === 27) {
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_I32, insn);
        return;
      }
      if (sub === 23 || sub === 26 || sub === 28) {
        popExpect(VAL_I32, insn);
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_V128, insn);
        return;
      }
      if (sub === 29) {
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_I64, insn);
        return;
      }
      if (sub === 30) {
        popExpect(VAL_I64, insn);
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_V128, insn);
        return;
      }
      if (sub === 31) {
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_F32, insn);
        return;
      }
      if (sub === 32) {
        popExpect(VAL_F32, insn);
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_V128, insn);
        return;
      }
      if (sub === 33) {
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_F64, insn);
        return;
      }
      popExpect(VAL_F64, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // v128.bitselect: (v128, v128, v128) -> (v128)
    if (sub === 82) {
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // Reductions returning i32: any_true, all_true, bitmask: (v128) -> (i32)
    if (
      sub === 83 ||
      sub === 99 || sub === 100 ||
      sub === 131 || sub === 132 ||
      sub === 163 || sub === 164 ||
      sub === 195 || sub === 196
    ) {
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_I32, insn);
      return;
    }

    // Vector shifts: (v128, i32) -> (v128)
    if (
      sub === 107 || sub === 108 || sub === 109 ||
      sub === 139 || sub === 140 || sub === 141 ||
      sub === 171 || sub === 172 || sub === 173 ||
      sub === 203 || sub === 204 || sub === 205
    ) {
      popExpect(VAL_I32, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // Unary v128 -> v128
    if (isSimdUnaryOp(sub)) {
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // Binary (v128, v128) -> (v128)
    if (isSimdBinaryOp(sub)) {
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    // Opt-in Relaxed SIMD (W3C Core 3.0, 11 Dec 2026 CRD, 0xfd 0x100..0x113)
    if (ctx.allowRelaxedSimd && sub >= 0x100 && sub <= 0x113) {
      if (sub >= 0x101 && sub <= 0x104) {
        // Unary relaxed trunc: (v128) -> (v128)
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_V128, insn);
        return;
      }
      if (sub === 0x100 || (sub >= 0x10d && sub <= 0x112)) {
        // Binary relaxed swizzle / min / max / q15mulr / dot_i16x8: (v128, v128) -> (v128)
        popExpect(VAL_V128, insn);
        popExpect(VAL_V128, insn);
        if (failure === null) pushVal(VAL_V128, insn);
        return;
      }
      // Ternary relaxed madd/nmadd (0x105..0x108), laneselect (0x109..0x10c), dot_add (0x113): (v128, v128, v128) -> (v128)
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      popExpect(VAL_V128, insn);
      if (failure === null) pushVal(VAL_V128, insn);
      return;
    }

    fail("wasm-unknown-opcode", `unknown 0xfd SIMD sub-opcode ${String(sub)}`, insn);
  };

  for (let pc = 0; pc < body.insns.length && failure === null; pc++) {
    const insn = body.insns[pc] as WasmInsn;
    const op = insn.opcode;
    ctx.totalInsns += 1;
    if (!chargeWork(1, insn)) break;

    if (op === 0x00) {
      setUnreachable();
    } else if (op === 0x01) {
      // nop
    } else if (op === 0x02 || op === 0x03 || op === 0x04) {
      if (ctrlStack.length >= WASM_MAX_CONTROL_DEPTH) {
        fail("wasm-control-depth", `control nesting exceeds maximum depth (${String(WASM_MAX_CONTROL_DEPTH)})`, insn);
        break;
      }
      if (op === 0x04) {
        popExpect(VAL_I32, insn);
        if (failure !== null) break;
      }
      if (insn.imm.kind !== "blocktype") {
        fail("wasm-invalid-blocktype", `expected blocktype immediate for ${insn.mnemonic}`, insn);
        break;
      }
      const btRes = resolveBlockTypes(ctx.types, insn.imm.blockType, ctx.allowSimd);
      if (btRes.ok === false) {
        fail(btRes.code, btRes.message, insn);
        break;
      }
      const bt = btRes.sig;
      popVals(bt.params, insn);
      if (failure !== null) break;
      ctrlStack.push({
        opcode: op,
        startTypes: bt.params,
        endTypes: bt.results,
        height: valStack.length,
        unreachable: false,
      });
      pushVals(bt.params, insn);
    } else if (op === 0x05) {
      const frame = ctrlStack.pop();
      if (frame === undefined || frame.opcode !== 0x04) {
        fail("wasm-unmatched-else", "else without matching if", insn);
        break;
      }
      ctrlStack.push(frame);
      popVals(frame.endTypes, insn);
      if (failure !== null) break;
      if (valStack.length !== frame.height) {
        fail("wasm-type-mismatch", "type mismatch: extra values on operand stack at else", insn);
        break;
      }
      ctrlStack.pop();
      ctrlStack.push({
        opcode: 0x05,
        startTypes: frame.startTypes,
        endTypes: frame.endTypes,
        height: frame.height,
        unreachable: false,
      });
      pushVals(frame.startTypes, insn);
    } else if (op === WASM_END_BYTE) {
      if (ctrlStack.length === 0) {
        fail("wasm-unmatched-end", "unexpected end with empty control stack", insn);
        break;
      }
      const frame = topCtrl();
      if (frame.opcode === 0x04 && frame.startTypes !== frame.endTypes) {
        if (frame.startTypes.length !== frame.endTypes.length) {
          fail("wasm-type-mismatch", "type mismatch: if without else must have matching param and result types", insn);
          break;
        }
        if (frame.startTypes.length > 0 && !chargeWork(frame.startTypes.length, insn)) {
          break;
        }
        if (!typeListEqual(frame.startTypes, frame.endTypes)) {
          fail("wasm-type-mismatch", "type mismatch: if without else must have matching param and result types", insn);
          break;
        }
      }
      popVals(frame.endTypes, insn);
      if (failure !== null) break;
      if (valStack.length !== frame.height) {
        fail("wasm-type-mismatch", "type mismatch: extra values on operand stack at end", insn);
        break;
      }
      ctrlStack.pop();
      if (ctrlStack.length > 0) {
        pushVals(frame.endTypes, insn);
      } else if (pc !== body.insns.length - 1) {
        fail("wasm-trailing-bytes", "trailing instructions after closing function end", insn);
        break;
      }
    } else if (op === 0x0c) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", "expected label index for br", insn);
        break;
      }
      const depth = insn.imm.value;
      if (depth >= ctrlStack.length) {
        fail("wasm-unknown-label", `branch label depth ${String(depth)} out of range`, insn);
        break;
      }
      const target = ctrlStack[ctrlStack.length - 1 - depth] as CtrlFrame;
      popVals(labelTypes(target), insn);
      if (failure !== null) break;
      setUnreachable();
    } else if (op === 0x0d) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", "expected label index for br_if", insn);
        break;
      }
      const depth = insn.imm.value;
      if (depth >= ctrlStack.length) {
        fail("wasm-unknown-label", `br_if label depth ${String(depth)} out of range`, insn);
        break;
      }
      popExpect(VAL_I32, insn);
      if (failure !== null) break;
      const target = ctrlStack[ctrlStack.length - 1 - depth] as CtrlFrame;
      const lt = labelTypes(target);
      popVals(lt, insn);
      if (failure !== null) break;
      pushVals(lt, insn);
    } else if (op === 0x0e) {
      popExpect(VAL_I32, insn);
      if (failure !== null) break;
      if (insn.imm.kind !== "br_table") {
        fail("wasm-invalid-immediate", "expected br_table immediate", insn);
        break;
      }
      const targets = insn.imm.targets;
      const defDepth = insn.imm.defaultTarget;
      if (!chargeWork(targets.length + 1, insn)) break;
      if (defDepth >= ctrlStack.length) {
        fail("wasm-unknown-label", `br_table default label depth ${String(defDepth)} out of range`, insn);
        break;
      }
      const defTypes = labelTypes(ctrlStack[ctrlStack.length - 1 - defDepth] as CtrlFrame);
      const arity = defTypes.length;
      const ctrl = topCtrl();
      const avail = valStack.length - ctrl.height;
      if (ctrlStack.length > ctx.brTableSeen.length) {
        ctx.brTableSeen = new Uint32Array(ctrlStack.length);
        ctx.brTableStamp = 0;
      }
      ctx.brTableStamp += 1;
      if (ctx.brTableStamp >= 0xffffffff) {
        for (let j = 0; j < ctx.brTableSeen.length; j++) {
          ctx.brTableSeen[j] = 0;
        }
        ctx.brTableStamp = 1;
      }
      const stamp = ctx.brTableStamp;
      const seen = ctx.brTableSeen;

      const checkTarget = (d: number): void => {
        if (d >= ctrlStack.length) {
          fail("wasm-unknown-label", `br_table label depth ${String(d)} out of range`, insn);
          return;
        }
        if ((seen[d] as number) === stamp) return;
        seen[d] = stamp;
        const lt = labelTypes(ctrlStack[ctrlStack.length - 1 - d] as CtrlFrame);
        if (lt.length !== arity) {
          fail("wasm-type-mismatch", "type mismatch: br_table targets have different arities", insn);
          return;
        }
        if (avail < arity && !ctrl.unreachable) {
          fail("wasm-type-mismatch", "type mismatch: operand stack underflow", insn);
          return;
        }
        const checkCount = avail < arity ? avail : arity;
        if (checkCount > 0) {
          if (!chargeWork(checkCount, insn)) return;
          const minK = arity - checkCount;
          for (let k = arity - 1; k >= minK; k--) {
            const stackIdx = valStack.length - (arity - k);
            const actual = valStack[stackIdx] as number;
            const expect = lt[k] as number;
            if (actual !== VAL_UNKNOWN && expect !== VAL_UNKNOWN && actual !== expect) {
              fail(
                "wasm-type-mismatch",
                `type mismatch: expected ${valTypeName(expect)}, got ${valTypeName(actual)}`,
                insn,
              );
              return;
            }
          }
        }
      };

      for (let i = 0; i < targets.length && failure === null; i++) {
        checkTarget(targets[i] as number);
      }
      if (failure === null) {
        checkTarget(defDepth);
      }
      if (failure !== null) break;
      setUnreachable();
    } else if (op === 0x0f) {
      popVals(fnSig.results, insn);
      if (failure !== null) break;
      setUnreachable();
    } else if (op === 0x10) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", "expected func index for call", insn);
        break;
      }
      const callee = ctx.funcs[insn.imm.value];
      if (callee === undefined) {
        fail("wasm-unknown-func", `unknown function index ${String(insn.imm.value)}`, insn);
        break;
      }
      popVals(callee.params, insn);
      if (failure !== null) break;
      pushVals(callee.results, insn);
    } else if (op === 0x11) {
      if (insn.imm.kind !== "call_indirect") {
        fail("wasm-invalid-immediate", "expected call_indirect immediate", insn);
        break;
      }
      const sig = ctx.types[insn.imm.typeIndex];
      if (sig === undefined) {
        fail("wasm-unknown-type", `unknown type index ${String(insn.imm.typeIndex)}`, insn);
        break;
      }
      const tbl = ctx.tables[insn.imm.tableIndex];
      if (tbl === undefined) {
        fail("wasm-unknown-table", `unknown table index ${String(insn.imm.tableIndex)}`, insn);
        break;
      }
      if (tbl.elemType !== VAL_FUNCREF) {
        fail("wasm-type-mismatch", "call_indirect requires a funcref table", insn);
        break;
      }
      popExpect(VAL_I32, insn);
      if (failure !== null) break;
      popVals(sig.params, insn);
      if (failure !== null) break;
      pushVals(sig.results, insn);
    } else if (op === 0x12) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", "expected func index for return_call", insn);
        break;
      }
      const callee = ctx.funcs[insn.imm.value];
      if (callee === undefined) {
        fail("wasm-unknown-func", `unknown function index ${String(insn.imm.value)}`, insn);
        break;
      }
      if (!chargeWork(1 + callee.results.length, insn)) break;
      if (callee.resultsSigId !== fnSig.resultsSigId) {
        fail("wasm-type-mismatch", "type mismatch: return_call callee result types do not match caller function return types", insn);
        break;
      }
      ctx.usesTailCalls = true;
      popVals(callee.params, insn);
      if (failure !== null) break;
      setUnreachable();
    } else if (op === 0x13) {
      if (insn.imm.kind !== "call_indirect") {
        fail("wasm-invalid-immediate", "expected return_call_indirect immediate", insn);
        break;
      }
      const sig = ctx.types[insn.imm.typeIndex];
      if (sig === undefined) {
        fail("wasm-unknown-type", `unknown type index ${String(insn.imm.typeIndex)}`, insn);
        break;
      }
      const tbl = ctx.tables[insn.imm.tableIndex];
      if (tbl === undefined) {
        fail("wasm-unknown-table", `unknown table index ${String(insn.imm.tableIndex)}`, insn);
        break;
      }
      if (tbl.elemType !== VAL_FUNCREF) {
        fail("wasm-type-mismatch", "return_call_indirect requires a funcref table", insn);
        break;
      }
      if (!chargeWork(1 + sig.results.length, insn)) break;
      if (sig.resultsSigId !== fnSig.resultsSigId) {
        fail("wasm-type-mismatch", "type mismatch: return_call_indirect callee result types do not match caller function return types", insn);
        break;
      }
      ctx.usesTailCalls = true;
      popExpect(VAL_I32, insn);
      if (failure !== null) break;
      popVals(sig.params, insn);
      if (failure !== null) break;
      setUnreachable();
    } else if (op === 0x1a) {
      popVal(insn);
    } else if (op === 0x1b) {
      popExpect(VAL_I32, insn);
      if (failure !== null) break;
      const t2 = popVal(insn);
      const t1 = popVal(insn);
      if (failure !== null) break;
      if ((t1 !== VAL_UNKNOWN && !isNumOrVecType(t1)) || (t2 !== VAL_UNKNOWN && !isNumOrVecType(t2))) {
        fail("wasm-type-mismatch", "type mismatch: untyped select does not accept reference types", insn);
        break;
      }
      if (t1 !== VAL_UNKNOWN && t2 !== VAL_UNKNOWN && t1 !== t2) {
        fail("wasm-type-mismatch", `type mismatch: select operands ${valTypeName(t1)} and ${valTypeName(t2)} differ`, insn);
        break;
      }
      pushVal(t1 === VAL_UNKNOWN ? t2 : t1, insn);
    } else if (op === 0x1c) {
      if (insn.imm.kind !== "select_typed" || insn.imm.valTypes.length !== 1) {
        fail("wasm-invalid-immediate", "typed select requires exactly one result value type", insn);
        break;
      }
      const vtName = insn.imm.valTypes[0] as WasmValType;
      if (vtName === "v128" && !ctx.allowSimd) {
        fail("simd-disallowed", "typed select with v128 is disallowed when SIMD is disabled", insn);
        break;
      }
      const t = valTypeCode(vtName);
      popExpect(VAL_I32, insn);
      popExpect(t, insn);
      popExpect(t, insn);
      if (failure !== null) break;
      pushVal(t, insn);
    } else if (op === 0x20 || op === 0x21 || op === 0x22) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", `expected local index for ${insn.mnemonic}`, insn);
        break;
      }
      const lt = localTypeAt(fnSig.params, loc.runEnds, loc.runTypes, loc.total, insn.imm.value);
      if (lt < 0) {
        fail("wasm-unknown-local", `unknown local index ${String(insn.imm.value)}`, insn);
        break;
      }
      if (op === 0x20) {
        pushVal(lt, insn);
      } else if (op === 0x21) {
        popExpect(lt, insn);
      } else {
        popExpect(lt, insn);
        if (failure === null) pushVal(lt, insn);
      }
    } else if (op === 0x23 || op === 0x24) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", `expected global index for ${insn.mnemonic}`, insn);
        break;
      }
      const g = ctx.globals[insn.imm.value];
      if (g === undefined) {
        fail("wasm-unknown-global", `unknown global index ${String(insn.imm.value)}`, insn);
        break;
      }
      if (op === 0x23) {
        pushVal(g.type, insn);
      } else {
        if (!g.mutable) {
          fail("wasm-immutable-global", `global ${String(insn.imm.value)} is immutable`, insn);
          break;
        }
        popExpect(g.type, insn);
      }
    } else if (op === 0x25 || op === 0x26) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", `expected table index for ${insn.mnemonic}`, insn);
        break;
      }
      const tbl = ctx.tables[insn.imm.value];
      if (tbl === undefined) {
        fail("wasm-unknown-table", `unknown table index ${String(insn.imm.value)}`, insn);
        break;
      }
      if (op === 0x25) {
        popExpect(VAL_I32, insn);
        if (failure === null) pushVal(tbl.elemType, insn);
      } else {
        popExpect(tbl.elemType, insn);
        popExpect(VAL_I32, insn);
      }
    } else if (op >= 0x28 && op <= 0x3e) {
      if (insn.imm.kind !== "memarg") {
        fail("wasm-invalid-immediate", `expected memarg immediate for ${insn.mnemonic}`, insn);
        break;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        break;
      }
      const spec = scalarMemSpec(op);
      if (insn.imm.align > spec.maxAlign) {
        fail(
          "wasm-alignment-exceeded",
          `alignment ${String(insn.imm.align)} exceeds natural alignment ${String(spec.maxAlign)} for ${insn.mnemonic}`,
          insn,
        );
        break;
      }
      const memAddrType = mem.is64 ? VAL_I64 : VAL_I32;
      if (spec.isStore) {
        popExpect(spec.valType, insn);
        popExpect(memAddrType, insn);
      } else {
        popExpect(memAddrType, insn);
        if (failure === null) pushVal(spec.valType, insn);
      }
    } else if (op === 0x3f) {
      if (insn.imm.kind !== "mem_zero") {
        fail("wasm-invalid-immediate", "expected memory index for memory.size", insn);
        break;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        break;
      }
      pushVal(mem.is64 ? VAL_I64 : VAL_I32, insn);
    } else if (op === 0x40) {
      ctx.usesMemoryGrow = true;
      if (insn.imm.kind !== "mem_zero") {
        fail("wasm-invalid-immediate", "expected memory index for memory.grow", insn);
        break;
      }
      const mem = ctx.memories[insn.imm.memIdx];
      if (!ctx.allowMemoryGrow || (mem !== undefined && mem.isShared)) {
        fail("memory-grow-disallowed", "memory.grow is disallowed by profile", insn);
        break;
      }
      if (mem === undefined) {
        fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
        break;
      }
      if (ctx.hasProfile && !mem.hasExplicitMax) {
        fail("memory-grow-unbounded", "memory.grow requires an explicit memory maximum limit", insn);
        break;
      }
      const memAddrType = mem.is64 ? VAL_I64 : VAL_I32;
      popExpect(memAddrType, insn);
      if (failure === null) pushVal(memAddrType, insn);
    } else if (op === 0x41) {
      pushVal(VAL_I32, insn);
    } else if (op === 0x42) {
      pushVal(VAL_I64, insn);
    } else if (op === 0x43) {
      pushVal(VAL_F32, insn);
    } else if (op === 0x44) {
      pushVal(VAL_F64, insn);
    } else if (op === 0x45) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x46 && op <= 0x4f) {
      popExpect(VAL_I32, insn);
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op === 0x50) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x51 && op <= 0x5a) {
      popExpect(VAL_I64, insn);
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x5b && op <= 0x60) {
      popExpect(VAL_F32, insn);
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x61 && op <= 0x66) {
      popExpect(VAL_F64, insn);
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x67 && op <= 0x69) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x6a && op <= 0x78) {
      popExpect(VAL_I32, insn);
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op >= 0x79 && op <= 0x7b) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_I64, insn);
    } else if (op >= 0x7c && op <= 0x8a) {
      popExpect(VAL_I64, insn);
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_I64, insn);
    } else if (op >= 0x8b && op <= 0x91) {
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_F32, insn);
    } else if (op >= 0x92 && op <= 0x98) {
      popExpect(VAL_F32, insn);
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_F32, insn);
    } else if (op >= 0x99 && op <= 0x9f) {
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_F64, insn);
    } else if (op >= 0xa0 && op <= 0xa6) {
      popExpect(VAL_F64, insn);
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_F64, insn);
    } else if (op === 0xa7) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op === 0xa8 || op === 0xa9 || op === 0xbc) {
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op === 0xaa || op === 0xab) {
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op === 0xac || op === 0xad) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_I64, insn);
    } else if (op === 0xae || op === 0xaf) {
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_I64, insn);
    } else if (op === 0xb0 || op === 0xb1 || op === 0xbd) {
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_I64, insn);
    } else if (op === 0xb2 || op === 0xb3 || op === 0xbe) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_F32, insn);
    } else if (op === 0xb4 || op === 0xb5) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_F32, insn);
    } else if (op === 0xb6) {
      popExpect(VAL_F64, insn);
      if (failure === null) pushVal(VAL_F32, insn);
    } else if (op === 0xb7 || op === 0xb8) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_F64, insn);
    } else if (op === 0xb9 || op === 0xba || op === 0xbf) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_F64, insn);
    } else if (op === 0xbb) {
      popExpect(VAL_F32, insn);
      if (failure === null) pushVal(VAL_F64, insn);
    } else if (op === 0xc0 || op === 0xc1) {
      popExpect(VAL_I32, insn);
      if (failure === null) pushVal(VAL_I32, insn);
    } else if (op === 0xc2 || op === 0xc3 || op === 0xc4) {
      popExpect(VAL_I64, insn);
      if (failure === null) pushVal(VAL_I64, insn);
    } else if (op === 0xd0) {
      if (insn.imm.kind !== "reftype") {
        fail("wasm-invalid-immediate", "expected reftype immediate for ref.null", insn);
        break;
      }
      pushVal(valTypeCode(insn.imm.refType), insn);
    } else if (op === 0xd1) {
      const t = popVal(insn);
      if (failure !== null) break;
      if (t !== VAL_UNKNOWN && !isRefType(t)) {
        fail("wasm-type-mismatch", `type mismatch: ref.is_null requires reference type, got ${valTypeName(t)}`, insn);
        break;
      }
      pushVal(VAL_I32, insn);
    } else if (op === 0xd2) {
      if (insn.imm.kind !== "u32") {
        fail("wasm-invalid-immediate", "expected func index for ref.func", insn);
        break;
      }
      const fnIdx = insn.imm.value;
      if (fnIdx >= ctx.funcs.length) {
        fail("wasm-unknown-func", `unknown function index ${String(fnIdx)} in ref.func`, insn);
        break;
      }
      if (!ctx.declaredFuncs.has(fnIdx)) {
        fail("wasm-undeclared-func-ref", `undeclared function reference ${String(fnIdx)} in ref.func`, insn);
        break;
      }
      pushVal(VAL_FUNCREF, insn);
    } else if (op === 0xfc) {
      const sub = insn.subOpcode;
      if (sub === 0 || sub === 1) {
        popExpect(VAL_F32, insn);
        if (failure === null) pushVal(VAL_I32, insn);
      } else if (sub === 2 || sub === 3) {
        popExpect(VAL_F64, insn);
        if (failure === null) pushVal(VAL_I32, insn);
      } else if (sub === 4 || sub === 5) {
        popExpect(VAL_F32, insn);
        if (failure === null) pushVal(VAL_I64, insn);
      } else if (sub === 6 || sub === 7) {
        popExpect(VAL_F64, insn);
        if (failure === null) pushVal(VAL_I64, insn);
      } else if (sub === 8) {
        if (!ctx.hasDataCount) {
          fail("wasm-datacount-required", "memory.init requires a DataCount section", insn);
          break;
        }
        if (insn.imm.kind !== "mem_init") {
          fail("wasm-invalid-immediate", "expected data and memory indices for memory.init", insn);
          break;
        }
        const mem = ctx.memories[insn.imm.memIdx];
        if (mem === undefined) {
          fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
          break;
        }
        if (insn.imm.dataIndex >= ctx.dataCount) {
          fail("wasm-unknown-data", `unknown data segment ${String(insn.imm.dataIndex)}`, insn);
          break;
        }
        // memory.init: (d: addrType, s: i32, n: i32) -> ()
        popExpect(VAL_I32, insn);
        popExpect(VAL_I32, insn);
        popExpect(mem.is64 ? VAL_I64 : VAL_I32, insn);
      } else if (sub === 9) {
        if (!ctx.hasDataCount) {
          fail("wasm-datacount-required", "data.drop requires a DataCount section", insn);
          break;
        }
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected data index for data.drop", insn);
          break;
        }
        if (insn.imm.value >= ctx.dataCount) {
          fail("wasm-unknown-data", `unknown data segment ${String(insn.imm.value)}`, insn);
          break;
        }
      } else if (sub === 10) {
        if (insn.imm.kind !== "mem_copy") {
          fail("wasm-invalid-immediate", "expected dst/src memory indices for memory.copy", insn);
          break;
        }
        const dstMem = ctx.memories[insn.imm.dstMemIdx];
        if (dstMem === undefined) {
          fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.dstMemIdx)}`, insn);
          break;
        }
        const srcMem = ctx.memories[insn.imm.srcMemIdx];
        if (srcMem === undefined) {
          fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.srcMemIdx)}`, insn);
          break;
        }
        // Wasm 3.0 Memory64 + Multi-Memory: memory.copy (d: dstAddr, s: srcAddr, n: min(dstAddr, srcAddr)) -> ()
        const nType = dstMem.is64 && srcMem.is64 ? VAL_I64 : VAL_I32;
        popExpect(nType, insn);
        popExpect(srcMem.is64 ? VAL_I64 : VAL_I32, insn);
        popExpect(dstMem.is64 ? VAL_I64 : VAL_I32, insn);
      } else if (sub === 11) {
        if (insn.imm.kind !== "mem_zero") {
          fail("wasm-invalid-immediate", "expected memory index for memory.fill", insn);
          break;
        }
        const mem = ctx.memories[insn.imm.memIdx];
        if (mem === undefined) {
          fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)}`, insn);
          break;
        }
        // memory.fill: (d: addrType, val: i32, n: addrType) -> ()
        const memAddrType = mem.is64 ? VAL_I64 : VAL_I32;
        popExpect(memAddrType, insn);
        popExpect(VAL_I32, insn);
        popExpect(memAddrType, insn);
      } else if (sub === 12) {
        if (insn.imm.kind !== "u32_pair") {
          fail("wasm-invalid-immediate", "expected elem/table indices for table.init", insn);
          break;
        }
        const elem = ctx.mod.elements[insn.imm.first];
        const tbl = ctx.tables[insn.imm.second];
        if (elem === undefined) {
          fail("wasm-unknown-elem", `unknown elem segment ${String(insn.imm.first)}`, insn);
          break;
        }
        if (tbl === undefined) {
          fail("wasm-unknown-table", `unknown table ${String(insn.imm.second)}`, insn);
          break;
        }
        if (valTypeCode(elem.refType) !== tbl.elemType) {
          fail("wasm-type-mismatch", "table.init element type mismatch", insn);
          break;
        }
        popExpect(VAL_I32, insn);
        popExpect(VAL_I32, insn);
        popExpect(VAL_I32, insn);
      } else if (sub === 13) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected elem index for elem.drop", insn);
          break;
        }
        if (insn.imm.value >= ctx.elemCount) {
          fail("wasm-unknown-elem", `unknown elem segment ${String(insn.imm.value)}`, insn);
          break;
        }
      } else if (sub === 14) {
        if (insn.imm.kind !== "u32_pair") {
          fail("wasm-invalid-immediate", "expected dst/src table indices for table.copy", insn);
          break;
        }
        const dst = ctx.tables[insn.imm.first];
        const src = ctx.tables[insn.imm.second];
        if (dst === undefined || src === undefined) {
          fail("wasm-unknown-table", "unknown table in table.copy", insn);
          break;
        }
        if (dst.elemType !== src.elemType) {
          fail("wasm-type-mismatch", "table.copy element type mismatch", insn);
          break;
        }
        popExpect(VAL_I32, insn);
        popExpect(VAL_I32, insn);
        popExpect(VAL_I32, insn);
      } else if (sub === 15) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected table index for table.grow", insn);
          break;
        }
        const tbl = ctx.tables[insn.imm.value];
        if (tbl === undefined) {
          fail("wasm-unknown-table", `unknown table ${String(insn.imm.value)}`, insn);
          break;
        }
        popExpect(VAL_I32, insn);
        popExpect(tbl.elemType, insn);
        if (failure === null) pushVal(VAL_I32, insn);
      } else if (sub === 16) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected table index for table.size", insn);
          break;
        }
        if (ctx.tables[insn.imm.value] === undefined) {
          fail("wasm-unknown-table", `unknown table ${String(insn.imm.value)}`, insn);
          break;
        }
        pushVal(VAL_I32, insn);
      } else if (sub === 17) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected table index for table.fill", insn);
          break;
        }
        const tbl = ctx.tables[insn.imm.value];
        if (tbl === undefined) {
          fail("wasm-unknown-table", `unknown table ${String(insn.imm.value)}`, insn);
          break;
        }
        popExpect(VAL_I32, insn);
        popExpect(tbl.elemType, insn);
        popExpect(VAL_I32, insn);
      } else if (ctx.allowWideArithmetic && (sub === 19 || sub === 20)) {
        // Opt-in Wide Arithmetic (i64.add128, i64.sub128): [i64, i64, i64, i64] -> [i64, i64]
        popExpect(VAL_I64, insn);
        popExpect(VAL_I64, insn);
        popExpect(VAL_I64, insn);
        popExpect(VAL_I64, insn);
        if (failure === null) {
          pushVal(VAL_I64, insn);
          if (failure === null) pushVal(VAL_I64, insn);
        }
      } else if (ctx.allowWideArithmetic && (sub === 21 || sub === 22)) {
        // Opt-in Wide Arithmetic (i64.mul_wide_s, i64.mul_wide_u): [i64, i64] -> [i64, i64]
        popExpect(VAL_I64, insn);
        popExpect(VAL_I64, insn);
        if (failure === null) {
          pushVal(VAL_I64, insn);
          if (failure === null) pushVal(VAL_I64, insn);
        }
      } else {
        fail("wasm-unknown-opcode", `unknown 0xfc sub-opcode ${String(sub)}`, insn);
        break;
      }
    } else if (op === 0xfd) {
      validateSimdInsn(insn);
    } else if (op === 0xfe) {
      ctx.usesAtomics = true;
      if (!ctx.allowThreads) {
        fail("atomics-disallowed", `atomic instruction ${insn.mnemonic} is disallowed when threads are disabled`, insn);
        break;
      }
      const sub = insn.subOpcode;
      if (sub === null) {
        fail("wasm-unknown-opcode", "missing 0xfe atomic sub-opcode", insn);
        break;
      }
      if (sub === 0x03) {
        // atomic.fence: [] -> [], does not require a declared memory.
        if (insn.imm.kind !== "none") {
          fail("wasm-invalid-immediate", "atomic.fence expects no memarg immediate", insn);
          break;
        }
      } else {
        if (insn.imm.kind !== "memarg") {
          fail("wasm-invalid-immediate", `expected memarg immediate for ${insn.mnemonic}`, insn);
          break;
        }
        const mem = ctx.memories[insn.imm.memIdx];
        if (mem === undefined) {
          fail("wasm-unknown-memory", `unknown memory ${String(insn.imm.memIdx)} for ${insn.mnemonic}`, insn);
          break;
        }
        const memAddrType = mem.is64 ? VAL_I64 : VAL_I32;
        const slotAligns: readonly number[] = [2, 3, 0, 1, 0, 1, 2];
        if (sub === 0x00) {
          // memory.atomic.notify: [addr, i32] -> [i32], exact align 2
          if (insn.imm.align !== 2) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment 2, got ${String(insn.imm.align)}`, insn);
            break;
          }
          popExpect(VAL_I32, insn);
          popExpect(memAddrType, insn);
          if (failure === null) pushVal(VAL_I32, insn);
        } else if (sub === 0x01) {
          // memory.atomic.wait32: [addr, i32, i64] -> [i32], exact align 2
          if (insn.imm.align !== 2) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment 2, got ${String(insn.imm.align)}`, insn);
            break;
          }
          popExpect(VAL_I64, insn);
          popExpect(VAL_I32, insn);
          popExpect(memAddrType, insn);
          if (failure === null) pushVal(VAL_I32, insn);
        } else if (sub === 0x02) {
          // memory.atomic.wait64: [addr, i64, i64] -> [i32], exact align 3
          if (insn.imm.align !== 3) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment 3, got ${String(insn.imm.align)}`, insn);
            break;
          }
          popExpect(VAL_I64, insn);
          popExpect(VAL_I64, insn);
          popExpect(memAddrType, insn);
          if (failure === null) pushVal(VAL_I32, insn);
        } else if (sub >= 0x10 && sub <= 0x16) {
          // atomic loads: [addr] -> [valType]
          const slot = sub - 0x10;
          const exactAlign = slotAligns[slot] as number;
          if (insn.imm.align !== exactAlign) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment ${String(exactAlign)}, got ${String(insn.imm.align)}`, insn);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(memAddrType, insn);
          if (failure === null) pushVal(valType, insn);
        } else if (sub >= 0x17 && sub <= 0x1d) {
          // atomic stores: [addr, valType] -> []
          const slot = sub - 0x17;
          const exactAlign = slotAligns[slot] as number;
          if (insn.imm.align !== exactAlign) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment ${String(exactAlign)}, got ${String(insn.imm.align)}`, insn);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(valType, insn);
          popExpect(memAddrType, insn);
        } else if (sub >= 0x1e && sub <= 0x47) {
          // atomic RMW (add, sub, and, or, xor, xchg): [addr, valType] -> [valType]
          const slot = (sub - 0x1e) % 7;
          const exactAlign = slotAligns[slot] as number;
          if (insn.imm.align !== exactAlign) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment ${String(exactAlign)}, got ${String(insn.imm.align)}`, insn);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(valType, insn);
          popExpect(memAddrType, insn);
          if (failure === null) pushVal(valType, insn);
        } else if (sub >= 0x48 && sub <= 0x4e) {
          // atomic cmpxchg: [addr, expected: valType, replacement: valType] -> [valType]
          const slot = sub - 0x48;
          const exactAlign = slotAligns[slot] as number;
          if (insn.imm.align !== exactAlign) {
            fail("wasm-atomic-alignment-mismatch", `atomic instruction ${insn.mnemonic} requires exact natural alignment ${String(exactAlign)}, got ${String(insn.imm.align)}`, insn);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(valType, insn);
          popExpect(valType, insn);
          popExpect(memAddrType, insn);
          if (failure === null) pushVal(valType, insn);
        } else {
          fail("wasm-unknown-opcode", `unknown 0xfe sub-opcode ${String(sub)}`, insn);
          break;
        }
      }
    } else {
      fail("wasm-unknown-opcode", `unknown opcode 0x${op.toString(16)}`, insn);
      break;
    }
  }

  if (failure !== null) {
    return failure;
  }
  if (ctrlStack.length !== 0) {
    return {
      code: "wasm-missing-end",
      message: "unclosed control block at end of function",
      section: "code",
      funcIndex: body.funcIndex,
      offset: body.bodyOffset,
      bytesHex: null,
    };
  }
  return null;
}

/**
 * Validates an already-decoded WebAssembly 2.0 (Core + Fixed-Width SIMD) module.
 *
 * When `rawBytes` is provided alongside `requirePadded: true`, also checks fixed-size
 * function slot closing `0x0b` bytes and `0x00` slack regions.
 */
export function validateDecodedWasmModule(
  mod: WasmDecodedModule,
  options: WasmValidateOptions = {},
  rawBytes: readonly number[] | null = null,
): WasmValidateResult {
  const profile = options.profile ?? null;
  const allowSimd = options.simd ?? (profile !== null ? profile.simd : true);
  const allowMemory64 = options.memory64 ?? (profile !== null && profile.memory.addressType === "i64");
  const threadsRes = resolveThreadsOption(options, profile);
  if (threadsRes.ok === false) {
    return {
      ok: false,
      code: threadsRes.code,
      message: threadsRes.message,
      section: null,
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const allowThreads = threadsRes.allowThreads;
  const hostImports = options.hostImports;
  if (hostImports !== undefined && hostImports.length > 0 && (profile === null || !isBrowserHostImportsProfile(profile))) {
    return {
      ok: false,
      code: "host-imports-disallowed",
      message:
        profile === null
          ? "browser --host-imports-file requires a wasm32-browser or wasm64-browser profile"
          : `profile ${profile.id} does not support browser --host-imports-file`,
      section: "import",
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const normWasiGrants = normalizeWasiGrants(options.wasiGrants);
  if (normWasiGrants.ok === false) {
    return {
      ok: false,
      code: "wasi-grant-disallowed",
      message: normWasiGrants.message,
      section: "import",
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const wasiGrants = normWasiGrants.grants;
  if (wasiGrants.length > 0 && (profile === null || !isWasiProfile(profile))) {
    return {
      ok: false,
      code: "wasi-grant-disallowed",
      message:
        profile === null
          ? "--wasi-grant requires a wasm32-wasi or wasm64-wasi profile"
          : `profile ${profile.id} does not support --wasi-grant`,
      section: "import",
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const allowUnboundedMemory = options.allowUnboundedMemory === true;
  if (allowUnboundedMemory && options.allowBoundedMemoryGrow === true) {
    return {
      ok: false,
      code: "memory-grow-unbounded",
      message: "cannot combine allowUnboundedMemory with allowBoundedMemoryGrow",
      section: "memory",
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const allowMemoryGrow = allowUnboundedMemory
    ? false
    : profile !== null
      ? resolveEffectiveAllowMemoryGrow(profile, options.allowBoundedMemoryGrow)
      : true;
  const requirePadded = options.requirePadded ?? false;
  const maxModuleBytes =
    options.maxModuleBytes ?? (profile !== null ? profile.maxModuleBytes : WASM_MAX_MODULE_BYTES);

  const failRes = (f: ValidationFailure): WasmValidateResult => ({
    ok: false,
    code: f.code,
    message: f.message,
    section: f.section,
    funcIndex: f.funcIndex,
    offset: f.offset,
    bytesHex: f.bytesHex,
    facts: null,
    oracle: { used: false, name: null, checked: 0 },
    disagreements: [],
  });

  if (mod.byteLength > maxModuleBytes) {
    return {
      ok: false,
      code: "module-too-large",
      message: `WebAssembly module (${String(mod.byteLength)} bytes) exceeds limit of ${String(maxModuleBytes)} bytes`,
      section: null,
      funcIndex: null,
      offset: 0,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }

  let workRemaining = WASM_MAX_VALIDATION_WORK;
  let usesSimd = false;
  let usesSharedMemory = false;

  // Check padded 5-byte LEB128 headers if requested.
  let allPaddedSizes = true;
  for (let i = 0; i < mod.sections.length; i++) {
    const sec = mod.sections[i]!;
    if (!sec.isPaddedSize) {
      allPaddedSizes = false;
      if (requirePadded) {
        return failRes({
          code: "leb128-unpadded",
          message: `section ${sec.name} at offset ${String(sec.offset)} does not use a 5-byte padded LEB128 size`,
          section: sec.name,
          funcIndex: null,
          offset: sec.sizeOffset,
          bytesHex: null,
        });
      }
    }
  }
  for (let i = 0; i < mod.codes.length; i++) {
    const body = mod.codes[i]!;
    if (!body.isPaddedSize) {
      allPaddedSizes = false;
      if (requirePadded) {
        return failRes({
          code: "leb128-unpadded",
          message: `code body ${String(body.funcIndex)} does not use a 5-byte padded LEB128 body_size`,
          section: "code",
          funcIndex: body.funcIndex,
          offset: body.sizeOffset,
          bytesHex: null,
        });
      }
    }
  }

  // Types section.
  const types: FuncSig[] = [];
  const resultsIntern = new Map<string, number>();
  for (let i = 0; i < mod.types.length; i++) {
    const ft = mod.types[i]!;
    workRemaining -= 1 + ft.params.length + ft.results.length;
    if (workRemaining < 0) {
      return failRes({
        code: "wasm-validation-budget",
        message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
        section: "type",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    for (let j = 0; j < ft.params.length; j++) {
      if (ft.params[j] === "v128") {
        usesSimd = true;
        if (!allowSimd) {
          return failRes({
            code: "simd-disallowed",
            message: `type ${String(i)}: v128 parameter is disallowed when SIMD is disabled`,
            section: "type",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
      }
    }
    for (let j = 0; j < ft.results.length; j++) {
      if (ft.results[j] === "v128") {
        usesSimd = true;
        if (!allowSimd) {
          return failRes({
            code: "simd-disallowed",
            message: `type ${String(i)}: v128 result is disallowed when SIMD is disabled`,
            section: "type",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
      }
    }
    types.push(toFuncSig(ft, resultsIntern));
  }

  // Imports section.
  const funcs: FuncSig[] = [];
  const importedGlobals: GlobalSig[] = [];
  const globals: GlobalSig[] = [];
  const tables: TableSig[] = [];
  const memories: MemSig[] = [];

  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (profile !== null) {
      const impFuncType = imp.desc.kind === "func" ? (mod.types[imp.desc.typeIndex] ?? null) : null;
      const impCheck = validateWasmImportForProfile(
        imp,
        impFuncType,
        profile,
        hostImports,
        allowUnboundedMemory,
        wasiGrants,
      );
      if (impCheck.ok === false) {
        return failRes({
          code: impCheck.code,
          message: impCheck.message,
          section: "import",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
    }
    if (imp.desc.kind === "func") {
      const sig = types[imp.desc.typeIndex];
      if (sig === undefined) {
        return failRes({
          code: "wasm-unknown-type",
          message: `import ${imp.module}.${imp.name}: unknown type index ${String(imp.desc.typeIndex)}`,
          section: "import",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      funcs.push(sig);
    } else if (imp.desc.kind === "memory") {
      const lim = imp.desc.memoryType.limits;
      const specCheck = validateSpecMemoryLimits(lim, allowMemory64, allowThreads, `import ${imp.module}.${imp.name}`);
      if (specCheck.ok === false) {
        return failRes({
          code: specCheck.code,
          message: specCheck.message,
          section: "import",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      if (profile !== null) {
        if (memories.length > 0) {
          return failRes({
            code: "memory-import-alias-disallowed",
            message: `import ${imp.module}.${imp.name}: multiple imported linear memories are disallowed because host memory imports can alias; declare additional memories locally`,
            section: "import",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
        const memCheck = validateWasmMemoryLimits(lim, profile, false, memories.length);
        if (memCheck.ok === false) {
          const minPages64 = safeU64Pages(lim.min, lim.minHi ?? 0);
          const allowNoMax =
            allowUnboundedMemory &&
            !allowMemoryGrow &&
            profile.threads !== true &&
            lim.max === null &&
            lim.shared !== true &&
            (lim.memory64 === true) === (profile.memory.addressType === "i64") &&
            minPages64 !== null &&
            minPages64 >= 0 &&
            minPages64 <= profile.memory.maxPages;
          if (!allowNoMax) {
            return failRes({
              code: memCheck.code,
              message: memCheck.message,
              section: "import",
              funcIndex: null,
              offset: null,
              bytesHex: null,
            });
          }
        }
      }
      if (lim.shared === true) usesSharedMemory = true;
      memories.push({
        is64: lim.memory64 === true,
        isShared: lim.shared === true,
        hasExplicitMax: lim.max !== null,
      });
    } else if (imp.desc.kind === "table") {
      const lim = imp.desc.tableType.limits;
      if (lim.shared === true || lim.memory64 === true) {
        return failRes({
          code: "wasm-invalid-limits",
          message: `import ${imp.module}.${imp.name}: tables cannot be shared or table64`,
          section: "import",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      if (lim.max !== null && lim.min > lim.max) {
        return failRes({
          code: "wasm-table-limit-invalid",
          message: `import ${imp.module}.${imp.name}: table min (${String(lim.min)}) exceeds max (${String(lim.max)})`,
          section: "import",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      tables.push({ elemType: valTypeCode(imp.desc.tableType.elemType) });
    } else if (imp.desc.kind === "global") {
      if (imp.desc.globalType.valType === "v128") {
        usesSimd = true;
        if (!allowSimd) {
          return failRes({
            code: "simd-disallowed",
            message: `import ${imp.module}.${imp.name}: v128 global is disallowed when SIMD is disabled`,
            section: "import",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
      }
      const gs: GlobalSig = {
        type: valTypeCode(imp.desc.globalType.valType),
        mutable: imp.desc.globalType.mutable,
      };
      importedGlobals.push(gs);
      globals.push(gs);
    }
  }

  // Function section.
  const importedFuncCount = funcs.length;
  for (let i = 0; i < mod.functions.length; i++) {
    const tIdx = mod.functions[i] as number;
    const sig = types[tIdx];
    if (sig === undefined) {
      return failRes({
        code: "wasm-unknown-type",
        message: `function ${String(importedFuncCount + i)}: unknown type index ${String(tIdx)}`,
        section: "function",
        funcIndex: importedFuncCount + i,
        offset: null,
        bytesHex: null,
      });
    }
    funcs.push(sig);
  }

  // Function count vs Code section count.
  if (mod.functions.length !== mod.codes.length) {
    return failRes({
      code: "wasm-func-code-mismatch",
      message: `function section count (${String(mod.functions.length)}) does not match code section count (${String(mod.codes.length)})`,
      section: "code",
      funcIndex: null,
      offset: null,
      bytesHex: null,
    });
  }

  // Table section.
  for (let i = 0; i < mod.tables.length; i++) {
    const tt = mod.tables[i]!;
    if (tt.limits.shared === true || tt.limits.memory64 === true) {
      return failRes({
        code: "wasm-invalid-limits",
        message: `table ${String(i)}: tables cannot be shared or table64`,
        section: "table",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    if (tt.limits.max !== null && tt.limits.min > tt.limits.max) {
      return failRes({
        code: "wasm-table-limit-invalid",
        message: `table ${String(i)}: min (${String(tt.limits.min)}) exceeds max (${String(tt.limits.max)})`,
        section: "table",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    tables.push({ elemType: valTypeCode(tt.elemType) });
  }

  // Memory section.
  for (let i = 0; i < mod.memories.length; i++) {
    const lim = mod.memories[i]!.limits;
    const specCheck = validateSpecMemoryLimits(lim, allowMemory64, allowThreads, `memory ${String(i)}`);
    if (specCheck.ok === false) {
      return failRes({
        code: specCheck.code,
        message: specCheck.message,
        section: "memory",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    if (profile !== null) {
      const memCheck = validateWasmMemoryLimits(lim, profile, false, memories.length);
      if (memCheck.ok === false) {
        const minPages64 = safeU64Pages(lim.min, lim.minHi ?? 0);
        const allowNoMax =
          allowUnboundedMemory &&
          !allowMemoryGrow &&
          profile.threads !== true &&
          lim.max === null &&
          lim.shared !== true &&
          (lim.memory64 === true) === (profile.memory.addressType === "i64") &&
          minPages64 !== null &&
          minPages64 >= 0 &&
          minPages64 <= profile.memory.maxPages;
        if (!allowNoMax) {
          return failRes({
            code: memCheck.code,
            message: memCheck.message,
            section: "memory",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
      }
    }
    if (lim.shared === true) usesSharedMemory = true;
    memories.push({
      is64: lim.memory64 === true,
      isShared: lim.shared === true,
      hasExplicitMax: lim.max !== null,
    });
  }

  const memCount = memories.length;
  const maxMemories = profile !== null ? profile.memory.maxMemories : WASM_UNPROFILED_MAX_MEMORIES;
  if (memCount > maxMemories) {
    return failRes({
      code: "memory-multiple-disallowed",
      message: `module declares ${String(memCount)} memories, exceeding limit of ${String(maxMemories)}`,
      section: "memory",
      funcIndex: null,
      offset: null,
      bytesHex: null,
    });
  }

  // DataCount section vs Data section count.
  if (mod.dataCount !== null && mod.dataCount !== mod.data.length) {
    return failRes({
      code: "wasm-datacount-mismatch",
      message: `data segment count (${String(mod.data.length)}) does not match DataCount section (${String(mod.dataCount)})`,
      section: "data_count",
      funcIndex: null,
      offset: null,
      bytesHex: null,
    });
  }

  // Declared function references (`C.refs`): every function index referenced in globals,
  // element segments, or exports (per WebAssembly 2.0 spec §3.4.10).
  const declaredFuncs = new Set<number>();

  // Global section.
  for (let i = 0; i < mod.globals.length; i++) {
    const g = mod.globals[i]!;
    workRemaining -= 1 + g.init.length;
    if (workRemaining < 0) {
      return failRes({
        code: "wasm-validation-budget",
        message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
        section: "global",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    if (g.globalType.valType === "v128") {
      usesSimd = true;
      if (!allowSimd) {
        return failRes({
          code: "simd-disallowed",
          message: `global ${String(i)}: v128 global is disallowed when SIMD is disabled`,
          section: "global",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
    }
    const gType = valTypeCode(g.globalType.valType);
    const err = validateConstExpr(
      g.init,
      gType,
      importedGlobals,
      funcs.length,
      allowSimd,
      "global",
      `global ${String(i)}`,
    );
    if (err !== null) return failRes(err);
    collectDeclaredFuncsFromExpr(g.init, declaredFuncs);
    globals.push({ type: gType, mutable: g.globalType.mutable });
  }

  // Export section: unique names and valid indices.
  const exportNames = new Set<string>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exportNames.has(exp.name)) {
      return failRes({
        code: "wasm-duplicate-export",
        message: `duplicate export name "${exp.name}"`,
        section: "export",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    exportNames.add(exp.name);
    if (exp.kind === "func") {
      if (exp.index >= funcs.length) {
        return failRes({
          code: "wasm-unknown-func",
          message: `export "${exp.name}": unknown func ${String(exp.index)}`,
          section: "export",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      declaredFuncs.add(exp.index);
    } else if (exp.kind === "table" && exp.index >= tables.length) {
      return failRes({
        code: "wasm-unknown-table",
        message: `export "${exp.name}": unknown table ${String(exp.index)}`,
        section: "export",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    } else if (exp.kind === "memory" && exp.index >= memCount) {
      return failRes({
        code: "wasm-unknown-memory",
        message: `export "${exp.name}": unknown memory ${String(exp.index)}`,
        section: "export",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    } else if (exp.kind === "global" && exp.index >= globals.length) {
      return failRes({
        code: "wasm-unknown-global",
        message: `export "${exp.name}": unknown global ${String(exp.index)}`,
        section: "export",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
  }

  // Start section.
  if (mod.start !== null) {
    const startSig = funcs[mod.start];
    if (startSig === undefined) {
      return failRes({
        code: "wasm-unknown-func",
        message: `start function ${String(mod.start)} out of range`,
        section: "start",
        funcIndex: null,
        offset: null,
        bytesHex: null,
      });
    }
    if (startSig.params.length !== 0 || startSig.results.length !== 0) {
      return failRes({
        code: "wasm-invalid-start",
        message: "start function must have type () -> ()",
        section: "start",
        funcIndex: mod.start,
        offset: null,
        bytesHex: null,
      });
    }
  }

  // Element section.
  for (let i = 0; i < mod.elements.length; i++) {
    const el = mod.elements[i]!;
    const elType = valTypeCode(el.refType);
    if (el.mode === "active") {
      const tblIdx = el.tableIndex ?? 0;
      const tbl = tables[tblIdx];
      if (tbl === undefined) {
        return failRes({
          code: "wasm-unknown-table",
          message: `element ${String(i)}: unknown table ${String(tblIdx)}`,
          section: "element",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      if (tbl.elemType !== elType) {
        return failRes({
          code: "wasm-type-mismatch",
          message: `element ${String(i)}: element type mismatch with table ${String(tblIdx)}`,
          section: "element",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      if (el.offsetExpr !== null) {
        workRemaining -= 1 + el.offsetExpr.length;
        if (workRemaining < 0) {
          return failRes({
            code: "wasm-validation-budget",
            message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
            section: "element",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
        const err = validateConstExpr(
          el.offsetExpr,
          VAL_I32,
          importedGlobals,
          funcs.length,
          allowSimd,
          "element",
          `element ${String(i)} offset`,
        );
        if (err !== null) return failRes(err);
        collectDeclaredFuncsFromExpr(el.offsetExpr, declaredFuncs);
      }
    }
    if (el.funcIndices !== null) {
      workRemaining -= el.funcIndices.length;
      if (workRemaining < 0) {
        return failRes({
          code: "wasm-validation-budget",
          message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
          section: "element",
          funcIndex: null,
          offset: null,
          bytesHex: null,
        });
      }
      for (let j = 0; j < el.funcIndices.length; j++) {
        const fnIdx = el.funcIndices[j] as number;
        if (fnIdx >= funcs.length) {
          return failRes({
            code: "wasm-unknown-func",
            message: `element ${String(i)} item ${String(j)}: unknown function index ${String(fnIdx)}`,
            section: "element",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
        declaredFuncs.add(fnIdx);
      }
    }
    if (el.initExprs !== null) {
      for (let j = 0; j < el.initExprs.length; j++) {
        const expr = el.initExprs[j]!;
        workRemaining -= 1 + expr.length;
        if (workRemaining < 0) {
          return failRes({
            code: "wasm-validation-budget",
            message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
            section: "element",
            funcIndex: null,
            offset: null,
            bytesHex: null,
          });
        }
        const err = validateConstExpr(
          expr,
          elType,
          importedGlobals,
          funcs.length,
          allowSimd,
          "element",
          `element ${String(i)} item ${String(j)}`,
        );
        if (err !== null) return failRes(err);
        collectDeclaredFuncsFromExpr(expr, declaredFuncs);
      }
    }
  }

  // Data section.
  for (let i = 0; i < mod.data.length; i++) {
    const seg = mod.data[i]!;
    if (seg.mode === "active") {
      const memIdx = seg.memoryIndex ?? 0;
      if (memIdx >= memCount) {
        return failRes({
          code: "wasm-unknown-memory",
          message: `data ${String(i)}: unknown memory ${String(memIdx)}`,
          section: "data",
          funcIndex: null,
          offset: seg.dataOffset,
          bytesHex: null,
        });
      }
      if (seg.offsetExpr !== null) {
        workRemaining -= 1 + seg.offsetExpr.length;
        if (workRemaining < 0) {
          return failRes({
            code: "wasm-validation-budget",
            message: `validation work budget (${String(WASM_MAX_VALIDATION_WORK)}) exceeded`,
            section: "data",
            funcIndex: null,
            offset: seg.dataOffset,
            bytesHex: null,
          });
        }
        const err = validateConstExpr(
          seg.offsetExpr,
          memories[memIdx]!.is64 ? VAL_I64 : VAL_I32,
          importedGlobals,
          funcs.length,
          allowSimd,
          "data",
          `data ${String(i)} offset`,
        );
        if (err !== null) return failRes(err);
      }
    }
  }

  // Code section: validate each function body.
  const ctx: ValidatorCtx = {
    mod,
    types,
    funcs,
    globals,
    tables,
    memories,
    hasProfile: profile !== null,
    dataCount: mod.dataCount !== null ? mod.dataCount : mod.data.length,
    hasDataCount: mod.dataCount !== null,
    elemCount: mod.elements.length,
    declaredFuncs,
    allowSimd,
    allowRelaxedSimd: options.features?.relaxedSimd === true,
    allowWideArithmetic: options.features?.wideArithmetic === true,
    allowThreads,
    allowMemoryGrow,
    maxStackDepthLimit: profile !== null ? profile.maxStackDepth : null,
    maxLocalsLimit: profile !== null ? profile.maxLocals : null,
    workRemaining,
    brTableSeen: new Uint32Array(WASM_MAX_CONTROL_DEPTH + 1),
    brTableStamp: 0,
    totalInsns: 0,
    peakStackDepth: 0,
    usesSimd,
    usesMemoryGrow: false,
    usesAtomics: false,
    usesTailCalls: false,
  };

  for (let i = 0; i < mod.codes.length; i++) {
    const body = mod.codes[i]!;
    if (profile !== null && body.bodySize > profile.maxSlotBytes) {
      return failRes({
        code: "capacity-overflow",
        message: `function ${String(body.funcIndex)} body is ${String(body.bodySize)} bytes, exceeding profile ${profile.id} cap of ${String(profile.maxSlotBytes)} bytes`,
        section: "code",
        funcIndex: body.funcIndex,
        offset: body.bodyOffset,
        bytesHex: null,
      });
    }
    if (requirePadded && rawBytes !== null) {
      const slackCheck = wasmSlotSlackProblem(
        rawBytes,
        `func_${String(body.funcIndex)}`,
        body.bodyOffset,
        body.bodySize - 1,
        body.bodySize,
        true,
      );
      if (slackCheck !== null) {
        return failRes({
          code: slackCheck.code,
          message: slackCheck.message,
          section: "code",
          funcIndex: body.funcIndex,
          offset: slackCheck.offset,
          bytesHex: null,
        });
      }
    }
    const typeIdx = mod.functions[i] as number;
    const bodyErr = validateCodeBody(ctx, body, typeIdx);
    if (bodyErr !== null) return failRes(bodyErr);
  }

  return {
    ok: true,
    code: "valid",
    message: "valid WebAssembly module",
    section: null,
    funcIndex: null,
    offset: null,
    bytesHex: null,
    facts: {
      bytes: mod.byteLength,
      sha256: rawBytes !== null ? sha256Hex(rawBytes) : "",
      profile: profile !== null ? profile.id : null,
      types: mod.types.length,
      imports: mod.imports.length,
      definedFuncs: mod.codes.length,
      tables: tables.length,
      memories: memCount,
      globals: globals.length,
      exports: mod.exports.length,
      elements: mod.elements.length,
      dataSegments: mod.data.length,
      instructions: ctx.totalInsns,
      maxStackDepth: ctx.peakStackDepth,
      usesSimd: ctx.usesSimd,
      usesMemoryGrow: ctx.usesMemoryGrow,
      usesSharedMemory,
      usesAtomics: ctx.usesAtomics,
      allPaddedSizes,
      ...(ctx.usesTailCalls ? { usesTailCalls: true as const } : {}),
    },
    oracle: { used: false, name: null, checked: 0 },
    disagreements: [],
  };
}

/**
 * Decodes, cross-checks with the independent oracle decoder, and validates raw `.wasm`
 * binary bytes against WebAssembly 2.0 Core + Fixed-Width SIMD rules and optional profile
 * policies.
 */
export function validateWasmModuleBytes(
  bytes: readonly number[],
  options: WasmValidateOptions = {},
): WasmValidateResult {
  const features = normalizeWasmFeatures(options.features);
  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return {
      ok: false,
      code: "wasm-feature-unsupported",
      message: featErr,
      section: null,
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const profile = options.profile ?? null;
  const allowSimd = options.simd ?? (profile !== null ? profile.simd : true);
  const allowMemory64 = options.memory64 ?? (profile !== null && profile.memory.addressType === "i64");
  const threadsRes = resolveThreadsOption(options, profile);
  if (threadsRes.ok === false) {
    return {
      ok: false,
      code: threadsRes.code,
      message: threadsRes.message,
      section: null,
      funcIndex: null,
      offset: null,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }
  const allowThreads = threadsRes.allowThreads;
  const requirePadded = options.requirePadded ?? false;
  const maxModuleBytes =
    options.maxModuleBytes ?? (profile !== null ? profile.maxModuleBytes : WASM_MAX_MODULE_BYTES);
  const skipOracle = options.skipOracle ?? false;

  if (bytes.length > maxModuleBytes) {
    return {
      ok: false,
      code: "module-too-large",
      message: `WebAssembly module (${String(bytes.length)} bytes) exceeds limit of ${String(maxModuleBytes)} bytes`,
      section: null,
      funcIndex: null,
      offset: 0,
      bytesHex: null,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }

  const decoded = decodeWasmModule(bytes, { simd: allowSimd, memory64: allowMemory64, threads: allowThreads, features });
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      section: null,
      funcIndex: null,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      facts: null,
      oracle: { used: false, name: null, checked: 0 },
      disagreements: [],
    };
  }

  let oracleInfo: { used: boolean; name: string | null; checked: number } = {
    used: false,
    name: null,
    checked: 0,
  };
  if (!skipOracle) {
    const check = crossCheckWasmModule(bytes, decoded.module, { simd: allowSimd, memory64: allowMemory64, threads: allowThreads, features });
    if (check.ok === false) {
      const first = check.disagreements.length > 0 ? check.disagreements[0]! : null;
      return {
        ok: false,
        code: check.code,
        message: check.message,
        section: null,
        funcIndex: null,
        offset: first === null ? null : first.offset,
        bytesHex: null,
        facts: null,
        oracle: { used: true, name: WASM_ORACLE_NAME, checked: 0 },
        disagreements: check.disagreements,
      };
    }
    oracleInfo = { used: true, name: WASM_ORACLE_NAME, checked: check.checkedInstructions };
  }

  const result = validateDecodedWasmModule(decoded.module, options, bytes);
  result.oracle = oracleInfo;
  return result;
}
