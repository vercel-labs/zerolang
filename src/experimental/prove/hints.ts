/**
 * Closed-JSON parser for per-architecture proof hints (`zerolang-proof-hints-v1`).
 *
 * Keeps `spec.json` portable and register-free while giving the x86-64 SMT prover
 * ABI register/flag bindings and loop invariants with termination ranking measures.
 * Uses `src/catalog/json.ts` (strict duplicate-key rejection, zero `JSON.parse`).
 */

import { createHash } from "node:crypto";
import { isProofTarget, type ProofTarget } from "../../arch/targets.ts";
import { parseJson, type JsonValue } from "../../catalog/json.ts";
import { ARM64_FORBIDDEN_REGS, ARM64_REG32, ARM64_REG64 } from "../../verify/isa-arm64.ts";
import { parseExprForHints, parseExprForHintsAnySort } from "./schema.ts";
import type { FpEnvAssumption } from "./fp-smt.ts";
import { collectReferencedFoldsInExpr, foldCountSpecExpr, type RoutineSpec, type SpecExpr, type SpecFold, type SpecLet, type SpecSort, type U65 } from "./types.ts";

export const HINTS_SCHEMA = "zerolang-proof-hints-v1";
export const MAX_CUTPOINTS = 64;
export const MAX_HINT_LETS = 64;
export const MAX_HINT_LET_EXPANDED_NODES = 4_096;

export type { ProofTarget };

export type RegBinding = {
  param: string;
  reg: string;
  /** When set, the parameter is the difference `reg - minusReg` at entry (64-bit only). */
  minusReg?: string;
};

export type RetBinding = {
  result: string;
  loc: string;
  /** When set, the result is the difference `loc - minusParam` (64-bit results only). */
  minusParam?: string;
};

export type HintInvariant = {
  label: string | null;
  offset: number;
  /** Per-invariant goal-side quantifier stride; overrides the root `forall_stride`. */
  unroll?: number;
  expr: SpecExpr;
  ranking: SpecExpr | null;
};

export type RetExprBinding = {
  result: string;
  expr: SpecExpr;
};

export type CalleeImplicitParam =
  | { kind: "int"; reg: string; minusReg?: string | null; sort: SpecSort; min: U65 | null; max: U65 | null }
  | {
      kind: "ptr";
      name?: string;
      reg: string;
      access: "read" | "write" | "readwrite";
      nullable: boolean;
      align?: number;
      spanReg: string | null;
      spanMinusReg?: string | null;
      spanSort: SpecSort | null;
      fixedSpan: number | null;
    };

/**
 * General Hoare callee summary payload for native (`linux-x86_64` / `linux-aarch64`) interprocedural
 * proofs (Hoare 1969 / Boogie modular procedure call rule): carries the proved callee's own spec and
 * hints so the call site checks `requires`, havocs modified memory + clobbers, and assumes `ensures`
 * inside an isolated callee frame.
 */
export type NativeHoareCalleeSummary = {
  spec: RoutineSpec;
  hints: ProofHints | null;
  /** Sealed caller-stack window from a native callee receipt (when writable, havocs `[callee_sp + forbiddenPrefixBytes, callee_sp + forbiddenPrefixBytes + windowBytes)`). */
  callerStackWindow?: {
    readonly forbiddenPrefixBytes: number;
    readonly windowBytes: number;
    readonly writable: boolean;
  } | null;
  /** Explicit attestation of whether the proved callee depends on the FP control environment (omitted = unknown, checked conservatively). */
  fpEnvDependent?: boolean;
  /** Explicit FP environment under which the callee proof was established (defaults to `spec.fpEnv` or target default). */
  fpEnv?: FpEnvAssumption | null;
};

/** Verified callee summary bound to a relative call or tail-call branch offset (populated only after proving the callee). */
export type CalleeSummaryHint = {
  target: number;
  tailCall: boolean;
  clobbers: string[];
  requires: SpecExpr[];
  ensures: SpecExpr[];
  /** Verified private stack bytes (`stackBytes + redZoneBytes`) used by the callee below entry `rsp`. */
  stackBytes?: number;
  /** Callee parameter bindings and implicit bounds/pointer preconditions from `calleeSpec.params`. */
  implicitParams?: CalleeImplicitParam[];
  /** Declared `memory.disjoint_pairs` from the callee's contract that must be proved at each call site. */
  disjointPairs?: readonly [string, string][];
  /** General Hoare summary (when present, evaluated directly in an isolated callee frame at the call site). */
  hoare?: NativeHoareCalleeSummary;
};

/** Verified or assumed callee summary bound to a wasm function index. */
export type WasmCalleeSummaryHint = {
  funcIndex: number;
  assumed: boolean;
  spec: RoutineSpec;
  specSha256: string;
  hintsSha256: string | null;
  paramTypes: ("i32" | "i64" | "f32" | "f64" | "v128")[];
  resultTypes: ("i32" | "i64" | "f32" | "f64" | "v128")[];
  paramBindings: { param: string; loc: string }[];
  retBindings: { result: string; loc: string }[];
  /** Well-founded termination ranking expression for sound self-recursive calls (Floyd 1967). */
  recursiveRanking?: SpecExpr | null;
  /** Caller entry SMT constant symbol holding the entry rank (`w0_rec_rank`) for self-recursive calls. */
  callerEntryRankSym?: string | null;
};

export type ProofHints = {
  schema: "zerolang-proof-hints-v1";
  target: ProofTarget;
  regBindings: RegBinding[];
  retBindings: RetBinding[];
  retExprs?: RetExprBinding[];
  invariants: HintInvariant[];
  /** Verified callee summaries attached programmatically after recursively proving `--callee`/`--callee-tail`. */
  calleeSummaries?: CalleeSummaryHint[];
  /** Verified or assumed wasm callee summaries attached programmatically from `--callee`. */
  wasmCalleeSummaries?: WasmCalleeSummaryHint[];
  /** Opt-in sound fixed-point loop auto-framing (default false). */
  autoFrame?: boolean;
  /**
   * Goal-side quantifier stride. When set, every `forall` in an invariant is discharged as
   * `forall j < hi - stride` plus the `stride` concrete instances in `[hi - stride, hi)`, so a
   * loop that advances a cursor by a constant block leaves the solver ground byte facts at a
   * concrete offset instead of a case split at a symbolic index. Default: no unrolling.
   */
  forallStride?: number;
  /**
   * Well-founded unsigned bitvector termination ranking expression over routine parameters
   * for sound self-recursive Wasm calls (Floyd 1967 / Hoare 1971).
   */
  recursionRanking?: SpecExpr | null;
};

export type HintsParseResult =
  | { ok: true; hints: ProofHints }
  | { ok: false; code: string; message: string };

const ALLOWED_ROOT_KEYS: readonly string[] = [
  "schema", "target", "lets", "reg_bindings", "ret_bindings", "ret_exprs", "invariants", "auto_frame", "forall_stride", "recursion_ranking",
];

const ALLOWED_INV_KEYS: readonly string[] = [
  "label", "offset", "expr", "ranking", "unroll",
];

const VALID_X64_REGS: readonly string[] = [
  "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
  "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
  "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
  "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
  "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl",
  "ah", "bh", "ch", "dh",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];

const VALID_X64_FLAGS: readonly string[] = ["cf", "zf", "sf", "of"];

export type ExtendedParamLoc =
  | { kind: "vec_lane0"; vecIdx: number; minBits: 128 | 256 | 512; key: string }
  | { kind: "vec_splat8"; vecIdx: number; minBits: 128 | 256 | 512; key: string }
  | { kind: "vec_lut16"; vecIdx: number; minBits: 512; key: string }
  | { kind: "stack_u8"; disp: number; key: string }
  | { kind: "stack_u32"; disp: number; key: string }
  | { kind: "stack_u64"; disp: number; key: string }
  | { kind: "stack_f32"; disp: number; key: string }
  | { kind: "stack_f64"; disp: number; key: string };

export function extendedStackLocWidth(loc: ExtendedParamLoc): 1 | 4 | 8 | null {
  if (loc.kind === "stack_u8") return 1;
  if (loc.kind === "stack_u32" || loc.kind === "stack_f32") return 4;
  if (loc.kind === "stack_u64" || loc.kind === "stack_f64") return 8;
  return null;
}

export function extendedStackLocSort(loc: ExtendedParamLoc): SpecSort | null {
  if (loc.kind === "stack_u8") return "u8";
  if (loc.kind === "stack_u32") return "u32";
  if (loc.kind === "stack_u64") return "u64";
  if (loc.kind === "stack_f32") return "f32";
  if (loc.kind === "stack_f64") return "f64";
  return null;
}

export function isStackParamLoc(loc: ExtendedParamLoc | null): loc is Extract<
  ExtendedParamLoc,
  { kind: "stack_u8" | "stack_u32" | "stack_u64" | "stack_f32" | "stack_f64" }
> {
  return loc !== null && extendedStackLocWidth(loc) !== null;
}

export function findOverlappingStackSpan(
  spans: readonly { lo: number; hi: number; name: string }[],
  lo: number,
  hi: number,
): string | null {
  for (let i = 0; i < spans.length; i++) {
    const s = spans[i]!;
    if (lo < s.hi && s.lo < hi) return s.name;
  }
  return null;
}

function parseVecRegInfo(raw: string): { idx: number; minBits: 128 | 256 | 512 } | null {
  let minBits: 128 | 256 | 512;
  let maxIdx: number;
  if (raw.startsWith("xmm")) {
    minBits = 128;
    maxIdx = 31;
  } else if (raw.startsWith("ymm")) {
    minBits = 256;
    maxIdx = 31;
  } else if (raw.startsWith("zmm")) {
    minBits = 512;
    maxIdx = 31;
  } else {
    return null;
  }
  const numStr = raw.slice(3);
  if (numStr.length === 0 || !/^\d+$/.test(numStr)) return null;
  const idx = Number(numStr);
  if (!Number.isInteger(idx) || idx < 0 || idx > maxIdx) return null;
  return { idx, minBits };
}

export function parseExtendedParamLoc(raw: string): ExtendedParamLoc | null {
  if (raw.startsWith("stack:+")) {
    const numStr = raw.slice(7);
    if (numStr.length === 0 || !/^\d+$/.test(numStr)) return null;
    const disp = Number(numStr);
    if (!Number.isInteger(disp) || disp < 0 || disp > 4096) return null;
    return { kind: "stack_u8", disp, key: "stack:" + String(disp) };
  }
  if (raw.startsWith("stack_u32:+")) {
    const numStr = raw.slice(11);
    if (numStr.length === 0 || !/^\d+$/.test(numStr)) return null;
    const disp = Number(numStr);
    if (!Number.isInteger(disp) || disp < 0 || disp > 4096 || disp % 4 !== 0) return null;
    return { kind: "stack_u32", disp, key: "stack_u32:" + String(disp) };
  }
  if (raw.startsWith("stack_u64:+")) {
    const numStr = raw.slice(11);
    if (numStr.length === 0 || !/^\d+$/.test(numStr)) return null;
    const disp = Number(numStr);
    if (!Number.isInteger(disp) || disp < 0 || disp > 4096 || disp % 8 !== 0) return null;
    return { kind: "stack_u64", disp, key: "stack_u64:" + String(disp) };
  }
  if (raw.startsWith("stack_f32:+")) {
    const numStr = raw.slice(11);
    if (numStr.length === 0 || !/^\d+$/.test(numStr)) return null;
    const disp = Number(numStr);
    if (!Number.isInteger(disp) || disp < 0 || disp > 4096 || disp % 4 !== 0) return null;
    return { kind: "stack_f32", disp, key: "stack_f32:" + String(disp) };
  }
  if (raw.startsWith("stack_f64:+")) {
    const numStr = raw.slice(11);
    if (numStr.length === 0 || !/^\d+$/.test(numStr)) return null;
    const disp = Number(numStr);
    if (!Number.isInteger(disp) || disp < 0 || disp > 4096 || disp % 8 !== 0) return null;
    return { kind: "stack_f64", disp, key: "stack_f64:" + String(disp) };
  }
  const colon = raw.indexOf(":");
  if (colon <= 0) return null;
  const regPart = raw.slice(0, colon);
  const mode = raw.slice(colon + 1);
  const vInfo = parseVecRegInfo(regPart);
  if (vInfo === null) return null;
  if (mode === "lane0" && regPart.startsWith("xmm")) {
    return { kind: "vec_lane0", vecIdx: vInfo.idx, minBits: vInfo.minBits, key: "vec:" + String(vInfo.idx) };
  }
  if (mode === "splat8") {
    return { kind: "vec_splat8", vecIdx: vInfo.idx, minBits: vInfo.minBits, key: "vec:" + String(vInfo.idx) };
  }
  if (mode === "lut16" && regPart.startsWith("zmm")) {
    return { kind: "vec_lut16", vecIdx: vInfo.idx, minBits: 512, key: "vec:" + String(vInfo.idx) };
  }
  return null;
}

/** Canonicalizes an x86-64 XMM FP register (`xmm0..xmm15`, with optional `_d0`/`_q0` lane tag) to `xmmN`. */
export function canonicalX64FpRegBase(name: string): string | null {
  const m = name.match(/^xmm(\d+)(?:_[dq]0)?$/);
  if (m === null) return null;
  const idx = Number(m[1]);
  if (!Number.isInteger(idx) || idx < 0 || idx > 15) return null;
  return "xmm" + String(idx);
}

export function isValidX64FpReg(name: string): boolean {
  return canonicalX64FpRegBase(name) !== null;
}

/** Canonicalizes an AArch64 FP/SIMD register (`s0..s31`, `d0..d31`, `v0..v31`) to `vN`. */
export function canonicalArm64FpRegBase(name: string): string | null {
  const m = name.match(/^[sdv](\d+)$/);
  if (m === null) return null;
  const idx = Number(m[1]);
  if (!Number.isInteger(idx) || idx < 0 || idx > 31) return null;
  return "v" + String(idx);
}

export function isValidArm64FpReg(name: string): boolean {
  return canonicalArm64FpRegBase(name) !== null;
}

export function isValidX64Reg(name: string): boolean {
  return VALID_X64_REGS.indexOf(name) >= 0;
}

export function isValidX64Flag(name: string): boolean {
  return VALID_X64_FLAGS.indexOf(name) >= 0;
}

/** Map any supported 64/32/16/8-bit x86-64 GPR spelling to its canonical 64-bit architectural base. */
export function canonicalX64RegBase(name: string): string | null {
  switch (name) {
    case "rax": case "eax": case "ax": case "al": case "ah": return "rax";
    case "rbx": case "ebx": case "bx": case "bl": case "bh": return "rbx";
    case "rcx": case "ecx": case "cx": case "cl": case "ch": return "rcx";
    case "rdx": case "edx": case "dx": case "dl": case "dh": return "rdx";
    case "rsi": case "esi": case "si": case "sil": return "rsi";
    case "rdi": case "edi": case "di": case "dil": return "rdi";
    case "rbp": case "ebp": case "bp": case "bpl": return "rbp";
    case "rsp": case "esp": case "sp": case "spl": return "rsp";
    case "r8": case "r8d": case "r8w": case "r8b": return "r8";
    case "r9": case "r9d": case "r9w": case "r9b": return "r9";
    case "r10": case "r10d": case "r10w": case "r10b": return "r10";
    case "r11": case "r11d": case "r11w": case "r11b": return "r11";
    case "r12": case "r12d": case "r12w": case "r12b": return "r12";
    case "r13": case "r13d": case "r13w": case "r13b": return "r13";
    case "r14": case "r14d": case "r14w": case "r14b": return "r14";
    case "r15": case "r15d": case "r15w": case "r15b": return "r15";
    default: return null;
  }
}

/** Exact ABI subregister spelling of a 64-bit architectural base for a given spec sort. */
export function subRegForSort(base64: string, sort: SpecSort): string {
  if (sort === "u8") {
    if (base64 === "rax") return "al";
    if (base64 === "rbx") return "bl";
    if (base64 === "rcx") return "cl";
    if (base64 === "rdx") return "dl";
    if (base64 === "rsi") return "sil";
    if (base64 === "rdi") return "dil";
    if (base64 === "rbp") return "bpl";
    if (base64 === "rsp") return "spl";
    return base64 + "b";
  }
  if (sort === "u16") {
    if (base64 === "rax") return "ax";
    if (base64 === "rbx") return "bx";
    if (base64 === "rcx") return "cx";
    if (base64 === "rdx") return "dx";
    if (base64 === "rsi") return "si";
    if (base64 === "rdi") return "di";
    if (base64 === "rbp") return "bp";
    if (base64 === "rsp") return "sp";
    return base64 + "w";
  }
  if (sort === "u32") {
    if (base64 === "rax") return "eax";
    if (base64 === "rbx") return "ebx";
    if (base64 === "rcx") return "ecx";
    if (base64 === "rdx") return "edx";
    if (base64 === "rsi") return "esi";
    if (base64 === "rdi") return "edi";
    if (base64 === "rbp") return "ebp";
    if (base64 === "rsp") return "esp";
    return base64 + "d";
  }
  return base64;
}

/**
 * Validate that an x86-64 register or flag location matches a spec sort exactly
 * (both bit-width and low-byte subregister spelling; flags are allowed only for `bool` when `allowFlags` is true).
 */
export function validateX64LocForSort(
  loc: string,
  sort: SpecSort,
  allowFlags: boolean,
): { ok: true; key: string } | { ok: false; message: string } {
  if (sort === "bool") {
    if (allowFlags && isValidX64Flag(loc)) {
      return { ok: true, key: "flag:" + loc };
    }
    return {
      ok: false,
      message: allowFlags
        ? `sort 'bool' requires an x86-64 flag (cf, zf, sf, of), got '${loc}'`
        : `sort 'bool' cannot bind to register '${loc}'`,
    };
  }
  if (sort === "f32" || sort === "f64" || sort === "vec4f" || sort === "vec2d" || sort === "v128") {
    const fpBase = canonicalX64FpRegBase(loc);
    if (fpBase === null) {
      return { ok: false, message: `sort '${sort}' requires an x86-64 XMM register (xmm0..xmm15), got '${loc}'` };
    }
    if (sort === "f32" && loc.endsWith("_q0")) {
      return { ok: false, message: `register '${loc}' does not match sort 'f32' (expected '${fpBase}' or '${fpBase}_d0')` };
    }
    if (sort === "f64" && loc.endsWith("_d0")) {
      return { ok: false, message: `register '${loc}' does not match sort 'f64' (expected '${fpBase}' or '${fpBase}_q0')` };
    }
    if ((sort === "vec4f" || sort === "vec2d" || sort === "v128") && (loc.endsWith("_d0") || loc.endsWith("_q0"))) {
      return { ok: false, message: `register '${loc}' does not match sort '${sort}' (expected '${fpBase}')` };
    }
    return { ok: true, key: "reg:" + fpBase };
  }
  if (sort !== "u8" && sort !== "u16" && sort !== "u32" && sort !== "u64") {
    return { ok: false, message: `unsupported x86-64 binding sort '${sort}'` };
  }
  if (isValidX64Flag(loc)) {
    return { ok: false, message: `sort '${sort}' requires an x86-64 GPR, not flag '${loc}'` };
  }
  const base = canonicalX64RegBase(loc);
  if (!isValidX64Reg(loc) || base === null) {
    return { ok: false, message: `'${loc}' is not a valid x86-64 GPR` };
  }
  const expected = subRegForSort(base, sort);
  if (loc !== expected) {
    return {
      ok: false,
      message: `register '${loc}' does not match sort '${sort}' (expected '${expected}' for '${base}')`,
    };
  }
  return { ok: true, key: "reg:" + base };
}

/**
 * Finds any directed cycle in a register delta-binding graph (`reg -> minus_reg`).
 * Since each parameter binds a distinct architectural register, every node has out-degree <= 1;
 * a cycle constrains independent parameters to sum to zero mod 2^64.
 */
export function findDeltaRegCycle(edges: Map<string, string>): string | null {
  for (const [startBase] of edges) {
    const visited = new Set<string>();
    let cur: string | undefined = startBase;
    while (cur !== undefined) {
      if (visited.has(cur)) return cur;
      visited.add(cur);
      cur = edges.get(cur);
    }
  }
  return null;
}

export function isValidArm64Flag(name: string): boolean {
  return (
    name === "n" ||
    name === "z" ||
    name === "c" ||
    name === "v" ||
    name === "nf" ||
    name === "zf" ||
    name === "cf" ||
    name === "vf"
  );
}

/** Canonicalizes ARM64 NZCV flag spellings (`nf` -> `n`, `zf` -> `z`, `cf` -> `c`, `vf` -> `v`). */
export function canonicalArm64Flag(name: string): "n" | "z" | "c" | "v" | null {
  if (name === "n" || name === "nf") return "n";
  if (name === "z" || name === "zf") return "z";
  if (name === "c" || name === "cf") return "c";
  if (name === "v" || name === "vf") return "v";
  return null;
}

/** Maps any allowed AArch64 64/32-bit GPR (`x0`..`x30`, `sp`, `w0`..`w30`, `wsp`, excluding forbidden `x18`/`w18`) to its canonical 64-bit base. */
export function canonicalArm64RegBase(name: string): string | null {
  const idx64 = ARM64_REG64.indexOf(name);
  if (idx64 >= 0) {
    const base = ARM64_REG64[idx64] as string;
    return ARM64_FORBIDDEN_REGS.indexOf(base) >= 0 ? null : base;
  }
  const idx32 = ARM64_REG32.indexOf(name);
  if (idx32 >= 0) {
    const base = ARM64_REG64[idx32] as string;
    return ARM64_FORBIDDEN_REGS.indexOf(base) >= 0 ? null : base;
  }
  return null;
}

export function isValidArm64Reg(name: string): boolean {
  return canonicalArm64RegBase(name) !== null;
}

/** Exact AAPCS64 register spelling of a 64-bit architectural base for a given spec sort (`u64` -> `xN`/`sp`, `u32`/`u16`/`u8` -> `wN`). */
export function arm64SubRegForSort(base64: string, sort: SpecSort): string {
  if (sort === "u32" || sort === "u16" || sort === "u8") {
    const idx = ARM64_REG64.indexOf(base64);
    if (idx >= 0) return ARM64_REG32[idx] as string;
  }
  return base64;
}

/**
 * Validate that an AArch64 register or NZCV flag location matches a spec sort exactly.
 * Flags are allowed only for `bool` when `allowFlags` is true; `u8`, `u16`, and `u32` bind `w0`..`w30`
 * (and `wsp` for `u32`); `u64` binds `x0`..`x30` or `sp`. Forbidden `x18`/`w18` are refused.
 */
export function validateArm64LocForSort(
  loc: string,
  sort: SpecSort,
  allowFlags: boolean,
): { ok: true; key: string } | { ok: false; message: string } {
  if (sort === "bool") {
    const cf = canonicalArm64Flag(loc);
    if (allowFlags && cf !== null) {
      return { ok: true, key: "flag:" + cf };
    }
    return {
      ok: false,
      message: allowFlags
        ? `sort 'bool' requires an AArch64 NZCV flag (n, z, c, v, nf, zf, cf, vf), got '${loc}'`
        : `sort 'bool' cannot bind to register '${loc}'`,
    };
  }
  if (sort === "f32" || sort === "f64" || sort === "vec4f" || sort === "vec2d" || sort === "v128") {
    const fpBase = canonicalArm64FpRegBase(loc);
    if (fpBase === null) {
      return { ok: false, message: `sort '${sort}' requires an AArch64 FP/SIMD register (s0..s31, d0..d31, or v0..v31), got '${loc}'` };
    }
    if (sort === "f32" && loc.startsWith("d")) {
      return { ok: false, message: `register '${loc}' does not match sort 'f32' (expected 's${fpBase.slice(1)}' or '${fpBase}')` };
    }
    if (sort === "f64" && loc.startsWith("s")) {
      return { ok: false, message: `register '${loc}' does not match sort 'f64' (expected 'd${fpBase.slice(1)}' or '${fpBase}')` };
    }
    if ((sort === "vec4f" || sort === "vec2d" || sort === "v128") && !loc.startsWith("v")) {
      return { ok: false, message: `register '${loc}' does not match sort '${sort}' (expected '${fpBase}')` };
    }
    return { ok: true, key: "reg:" + fpBase };
  }
  if (sort !== "u8" && sort !== "u16" && sort !== "u32" && sort !== "u64") {
    return { ok: false, message: `unsupported AArch64 binding sort '${sort}'` };
  }
  if (isValidArm64Flag(loc)) {
    return { ok: false, message: `sort '${sort}' requires an AArch64 GPR, not flag '${loc}'` };
  }
  const base = canonicalArm64RegBase(loc);
  if (base === null) {
    return { ok: false, message: `'${loc}' is not a valid allowed AArch64 GPR` };
  }
  if ((sort === "u8" || sort === "u16") && base === "sp") {
    return { ok: false, message: `register '${loc}' cannot bind sort '${sort}'` };
  }
  const expected = arm64SubRegForSort(base, sort);
  if (loc !== expected) {
    return {
      ok: false,
      message: `register '${loc}' does not match sort '${sort}' (expected '${expected}' for '${base}')`,
    };
  }
  return { ok: true, key: "reg:" + base };
}

export type RetExprObservationCheckResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: "hints-ret-expr-disallowed-op"; readonly message: string };

/**
 * Soundness gate (`ZL-P0-1`): restricts `ret_exprs` strictly to exit machine-state
 * observations (`reg`, `flag`, `vec_*`, `load_*(post)`) combined with scalar parameters,
 * literals, or entry registers via pure scalar arithmetic/bitwise/comparison/boolean/`ite`/FP ops.
 *
 * Refuses `forall_*`, `exists_*`, `fold`/`fold_at`, `load_*(pre)`, frame/memory-unchanged
 * assertions, and expressions that observe no exit machine state (pure constants, pure params,
 * or entry-only expressions), preventing a hint from defining or replacing a spec's result.
 */
export function validateRetExprObservation(expr: SpecExpr): RetExprObservationCheckResult {
  let hasExitObservation = false;
  const check = (e: SpecExpr): string | null => {
    switch (e.op) {
      case "reg":
      case "flag":
      case "vec_eq":
      case "vec_lane":
      case "vec_lane_sum":
        hasExitObservation = true;
        return null;
      case "vec_broadcast_eq":
        hasExitObservation = true;
        return check(e.value);
      case "load":
        if (e.mem === "pre") {
          return "pre-state memory load (`load_*(pre)`) is forbidden in ret_exprs";
        }
        hasExitObservation = true;
        return check(e.off);
      case "lit":
      case "param":
      case "entry_reg":
        return null;
      case "bin":
      case "cmp":
      case "fp_bin":
      case "fp_cmp":
        return check(e.a) ?? check(e.b);
      case "bitnot":
      case "zext":
      case "sext":
      case "trunc":
      case "not":
      case "fp_un":
      case "fp_pred":
      case "fp_cast":
      case "vec4f_lane":
      case "vec2d_lane":
        return check(e.x);
      case "fp_fma":
        return check(e.a) ?? check(e.b) ?? check(e.c);
      case "and":
      case "or":
        for (let i = 0; i < e.args.length; i++) {
          const err = check(e.args[i]!);
          if (err !== null) return err;
        }
        return null;
      case "ite":
        return check(e.cond) ?? check(e.thenExpr) ?? check(e.elseExpr);
      case "quant":
        return `quantifier '${e.quant}' is forbidden in ret_exprs`;
      case "fold_at":
        return `fold '${e.name}' is forbidden in ret_exprs`;
      case "mem_unchanged_all":
      case "frame_outside":
      case "frame_outside_many":
      case "result":
      case "var":
      case "let":
      case "acc":
      case "elem":
      case "elem2":
      case "idx":
        return `spec operator '${e.op}' is forbidden in ret_exprs`;
    }
  };
  const err = check(expr);
  if (err !== null) {
    return { ok: false, code: "hints-ret-expr-disallowed-op", message: err };
  }
  if (!hasExitObservation) {
    return {
      ok: false,
      code: "hints-ret-expr-disallowed-op",
      message: "ret_exprs must observe at least one exit machine-state value (reg, flag, vec_*, or post-state load)",
    };
  }
  return { ok: true };
}

export const PROOF_BINDINGS_SCHEMA = "zerolang-proof-bindings-v1";

function canonicalSpecExprJson(e: SpecExpr): string {
  const q = (s: string): string => JSON.stringify(s);
  switch (e.op) {
    case "param":
    case "result":
    case "var":
    case "let":
    case "flag":
      return '{"op":' + q(e.op) + ',"name":' + q(e.name) + "}";
    case "acc":
    case "elem":
    case "elem2":
    case "idx":
    case "mem_unchanged_all":
      return '{"op":' + q(e.op) + "}";
    case "lit":
      return '{"op":"lit","sort":' + q(e.sort) + ',"raw":' + q(e.raw) + ',"bool":' + (e.boolValue ? "true" : "false") + "}";
    case "reg":
    case "entry_reg":
      return '{"op":' + q(e.op) + ',"name":' + q(e.name) + ',"sort":' + q(e.sort) + "}";
    case "bin":
      return '{"op":"bin","binOp":' + q(e.binOp) + ',"a":' + canonicalSpecExprJson(e.a) + ',"b":' + canonicalSpecExprJson(e.b) + "}";
    case "cmp":
      return '{"op":"cmp","cmpOp":' + q(e.cmpOp) + ',"a":' + canonicalSpecExprJson(e.a) + ',"b":' + canonicalSpecExprJson(e.b) + "}";
    case "bitnot":
    case "not":
      return '{"op":' + q(e.op) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
    case "zext":
    case "sext":
    case "trunc":
      return '{"op":' + q(e.op) + ',"target":' + q(e.target) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
    case "and":
    case "or": {
      const parts: string[] = [];
      for (let i = 0; i < e.args.length; i++) parts.push(canonicalSpecExprJson(e.args[i]!));
      return '{"op":' + q(e.op) + ',"args":[' + parts.join(",") + "]}";
    }
    case "ite":
      return '{"op":"ite","cond":' + canonicalSpecExprJson(e.cond) + ',"then":' + canonicalSpecExprJson(e.thenExpr) + ',"else":' + canonicalSpecExprJson(e.elseExpr) + "}";
    case "load":
      return (
        '{"op":"load","width":' +
        String(e.width) +
        (e.sort !== undefined ? ',"sort":' + q(e.sort) : "") +
        ',"mem":' +
        q(e.mem) +
        ',"ptr":' +
        q(e.ptr) +
        ',"off":' +
        canonicalSpecExprJson(e.off) +
        "}"
      );
    case "quant":
      return '{"op":"quant","quant":' + q(e.quant) + ',"var":' + q(e.varName) + ',"lo":' + canonicalSpecExprJson(e.lo) + ',"hi":' + canonicalSpecExprJson(e.hi) + ',"body":' + canonicalSpecExprJson(e.body) + "}";
    case "fold_at":
      return '{"op":"fold_at","name":' + q(e.name) + ',"index":' + canonicalSpecExprJson(e.index) + "}";
    case "frame_outside":
      return '{"op":"frame_outside","ptr":' + q(e.ptr) + ',"off":' + canonicalSpecExprJson(e.off) + ',"len":' + canonicalSpecExprJson(e.len) + "}";
    case "frame_outside_many": {
      const rParts: string[] = [];
      for (let i = 0; i < e.regions.length; i++) {
        const reg = e.regions[i]!;
        rParts.push('{"ptr":' + q(reg.ptr) + ',"off":' + canonicalSpecExprJson(reg.off) + ',"len":' + canonicalSpecExprJson(reg.len) + "}");
      }
      return '{"op":"frame_outside_many","regions":[' + rParts.join(",") + "]}";
    }
    case "vec_broadcast_eq":
      return '{"op":"vec_broadcast_eq","reg":' + q(e.reg) + ',"value":' + canonicalSpecExprJson(e.value) + "}";
    case "vec_eq":
      return '{"op":"vec_eq","reg":' + q(e.reg) + ',"hex":' + q(e.hex) + "}";
    case "vec_lane":
      return '{"op":"vec_lane","reg":' + q(e.reg) + ',"laneBits":' + String(e.laneBits) + ',"index":' + String(e.index) + ',"sort":' + q(e.sort) + "}";
    case "vec_lane_sum":
      return '{"op":"vec_lane_sum","reg":' + q(e.reg) + ',"laneBits":' + String(e.laneBits) + "}";
    case "fp_bin":
      return '{"op":"fp_bin","fpOp":' + q(e.fpOp) + ',"sort":' + q(e.sort) + ',"rm":' + q(e.rm) + ',"a":' + canonicalSpecExprJson(e.a) + ',"b":' + canonicalSpecExprJson(e.b) + "}";
    case "fp_fma":
      return '{"op":"fp_fma","sort":' + q(e.sort) + ',"rm":' + q(e.rm) + ',"a":' + canonicalSpecExprJson(e.a) + ',"b":' + canonicalSpecExprJson(e.b) + ',"c":' + canonicalSpecExprJson(e.c) + "}";
    case "fp_un":
      return '{"op":"fp_un","fpOp":' + q(e.fpOp) + ',"sort":' + q(e.sort) + ',"rm":' + q(e.rm) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
    case "fp_cmp":
      return '{"op":"fp_cmp","cmpOp":' + q(e.cmpOp) + ',"sort":' + q(e.sort) + ',"a":' + canonicalSpecExprJson(e.a) + ',"b":' + canonicalSpecExprJson(e.b) + "}";
    case "fp_pred":
      return '{"op":"fp_pred","pred":' + q(e.pred) + ',"sort":' + q(e.sort) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
    case "fp_cast":
      return '{"op":"fp_cast","kind":' + q(e.kind) + ',"fromSort":' + q(e.fromSort) + ',"toSort":' + q(e.toSort) + ',"rm":' + q(e.rm) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
    case "vec4f_lane":
      return '{"op":"vec4f_lane","lane":' + String(e.lane) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
    case "vec2d_lane":
      return '{"op":"vec2d_lane","lane":' + String(e.lane) + ',"x":' + canonicalSpecExprJson(e.x) + "}";
  }
}

/**
 * Computes the canonical SHA-256 digest of the theorem-relevant bindings (`reg_bindings`,
 * `ret_bindings`, `ret_exprs`) from parsed proof hints (`ZL-P0-1`).
 * Returns `null` when no hints or no bindings are present.
 */
export function computeBindingsSha256(hints: ProofHints | null): string | null {
  if (hints === null) return null;
  const regB = [...hints.regBindings].sort((a, b) => (a.param < b.param ? -1 : a.param > b.param ? 1 : 0));
  const retB = [...hints.retBindings].sort((a, b) => (a.result < b.result ? -1 : a.result > b.result ? 1 : 0));
  const retE = hints.retExprs !== undefined
    ? [...hints.retExprs].sort((a, b) => (a.result < b.result ? -1 : a.result > b.result ? 1 : 0))
    : [];
  if (regB.length === 0 && retB.length === 0 && retE.length === 0) return null;
  const q = (s: string): string => JSON.stringify(s);
  const regParts: string[] = [];
  for (let i = 0; i < regB.length; i++) {
    const rb = regB[i]!;
    const mr = rb.minusReg !== undefined && rb.minusReg !== null ? q(rb.minusReg) : "null";
    regParts.push('{"param":' + q(rb.param) + ',"reg":' + q(rb.reg) + ',"minus_reg":' + mr + "}");
  }
  const retParts: string[] = [];
  for (let i = 0; i < retB.length; i++) {
    const rb = retB[i]!;
    const mp = rb.minusParam !== undefined && rb.minusParam !== null ? q(rb.minusParam) : "null";
    retParts.push('{"result":' + q(rb.result) + ',"loc":' + q(rb.loc) + ',"minus_param":' + mp + "}");
  }
  const exprParts: string[] = [];
  for (let i = 0; i < retE.length; i++) {
    const re = retE[i]!;
    exprParts.push('{"result":' + q(re.result) + ',"expr":' + canonicalSpecExprJson(re.expr) + "}");
  }
  const payload =
    PROOF_BINDINGS_SCHEMA + "\n" +
    '{"target":' + q(hints.target) +
    ',"reg_bindings":[' + regParts.join(",") + "]" +
    ',"ret_bindings":[' + retParts.join(",") + "]" +
    ',"ret_exprs":[' + exprParts.join(",") + "]}";
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

export type SpecAndBindingsStrengthResult = {
  readonly ok: boolean;
  readonly bindings_sha256: string | null;
  readonly violations: readonly string[];
};

/**
 * Evaluates spec + bindings soundness (`ZL-P0-1`): verifies non-empty ensures and enforces that
 * every `ret_exprs` binding strictly observes exit machine state with zero quantifiers/folds/pre-loads.
 */
export function evaluateSpecAndBindingsStrength(
  spec: RoutineSpec,
  hints: ProofHints | null,
): SpecAndBindingsStrengthResult {
  const violations: string[] = [];
  if (spec.ensures.length === 0) {
    violations.push("spec has empty ensures");
  }
  if (hints !== null && hints.retExprs !== undefined) {
    for (let i = 0; i < hints.retExprs.length; i++) {
      const re = hints.retExprs[i]!;
      const obs = validateRetExprObservation(re.expr);
      if (!obs.ok) {
        violations.push(`ret_exprs['${re.result}']: ${obs.message}`);
      }
    }
  }
  return {
    ok: violations.length === 0,
    bindings_sha256: computeBindingsSha256(hints),
    violations,
  };
}

export function validateHintExprMachineRefs(expr: SpecExpr, target: ProofTarget): string | null {
  if (expr.op === "flag") {
    if (target === "linux-x86_64" && !isValidX64Flag(expr.name)) {
      return `flag '${expr.name}' is not a valid linux-x86_64 flag (expected cf, zf, sf, of)`;
    }
    if (target === "linux-aarch64" && !isValidArm64Flag(expr.name)) {
      return `flag '${expr.name}' is not a valid linux-aarch64 NZCV flag (expected n, z, c, v, nf, zf, cf, vf)`;
    }
    if (target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads") {
      return `flag '${expr.name}' is not valid for target ${target}`;
    }
    return null;
  }
  if (expr.op === "vec_broadcast_eq" || expr.op === "vec_eq" || expr.op === "vec_lane" || expr.op === "vec_lane_sum") {
    if (target === "linux-x86_64") {
      const m = /^(xmm|ymm|zmm)(\d+)$/.exec(expr.reg);
      const n = m !== null ? Number.parseInt(m[2] as string, 10) : -1;
      const maxIdx = m !== null && m[1] === "zmm" ? 31 : 15;
      if (m === null || n < 0 || n > maxIdx) {
        return `vector register '${expr.reg}' is not a valid x86-64 xmm0..xmm15, ymm0..ymm15, or zmm0..zmm31 register`;
      }
      if (expr.op === "vec_eq") {
        if (expr.reg.startsWith("xmm") && expr.hex.length !== 32) {
          return `vec_eq on '${expr.reg}' requires 32 hex chars (128 bits)`;
        }
        if (expr.reg.startsWith("ymm") && expr.hex.length !== 64) {
          return `vec_eq on '${expr.reg}' requires 64 hex chars (256 bits)`;
        }
        if (expr.reg.startsWith("zmm") && expr.hex.length !== 128) {
          return `vec_eq on '${expr.reg}' requires 128 hex chars (512 bits)`;
        }
      }
      if (expr.op === "vec_lane") {
        const totalBits = expr.reg.startsWith("zmm") ? 512 : expr.reg.startsWith("ymm") ? 256 : 128;
        const maxLanes = totalBits / expr.laneBits;
        if (!Number.isInteger(expr.index) || expr.index < 0 || expr.index >= maxLanes) {
          return `vec_lane index ${String(expr.index)} out of range for '${expr.reg}' (${String(maxLanes)} lanes of ${String(expr.laneBits)} bits)`;
        }
      }
    } else if (target === "linux-aarch64") {
      const m = /^v(0|[1-9]\d?)$/.exec(expr.reg);
      const n = m !== null ? Number.parseInt(m[1] as string, 10) : -1;
      if (m === null || n < 0 || n > 31) {
        return `vector register '${expr.reg}' is not a valid aarch64 v0..v31 register`;
      }
      if (expr.op === "vec_eq" && expr.hex.length !== 32) {
        return `vec_eq on '${expr.reg}' requires 32 hex chars (128 bits)`;
      }
      if (expr.op === "vec_lane") {
        const maxLanes = 128 / expr.laneBits;
        if (!Number.isInteger(expr.index) || expr.index < 0 || expr.index >= maxLanes) {
          return `vec_lane index ${String(expr.index)} out of range for '${expr.reg}' (${String(maxLanes)} lanes of ${String(expr.laneBits)} bits)`;
        }
      }
    } else if (
      target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads"
    ) {
      if (!isValidWasmLocalOnly(expr.reg)) {
        return `vector local '${expr.reg}' is not a valid ${target} local0..local255 local`;
      }
      if (expr.op === "vec_eq" && expr.hex.length !== 32) {
        return `vec_eq on '${expr.reg}' requires 32 hex chars (128 bits)`;
      }
      if (expr.op === "vec_lane") {
        const maxLanes = 128 / expr.laneBits;
        if (!Number.isInteger(expr.index) || expr.index < 0 || expr.index >= maxLanes) {
          return `vec_lane index ${String(expr.index)} out of range for '${expr.reg}' (${String(maxLanes)} lanes of ${String(expr.laneBits)} bits)`;
        }
      }
    } else {
      return `vector hint op '${expr.op}' is not valid for target ${target}`;
    }
    if (expr.op === "vec_broadcast_eq") {
      return validateHintExprMachineRefs(expr.value, target);
    }
    return null;
  }
  if (expr.op === "reg" || expr.op === "entry_reg") {
    if (target === "linux-aarch64") {
      const check = validateArm64LocForSort(expr.name, expr.sort, false);
      if (!check.ok) return check.message;
    } else if (target === "linux-x86_64" && expr.op === "entry_reg") {
      const isVecLane =
        (expr.sort === "u8" && /^[xyz]mm([0-9]|[12][0-9]|3[01])_b\d+$/.test(expr.name)) ||
        (expr.sort === "u64" && /^[xyz]mm([0-9]|[12][0-9]|3[01])_q\d+$/.test(expr.name));
      if (!isVecLane) {
        const check = validateX64LocForSort(expr.name, expr.sort, false);
        if (!check.ok) return check.message;
      }
    } else if (target === "linux-x86_64" && expr.op === "reg") {
      const validX64 =
        canonicalX64RegBase(expr.name) !== null ||
        /^k[0-7]$/.test(expr.name) ||
        /^[xyz]mm([0-9]|[12][0-9]|3[01])(_[bdq]\d+)?$/.test(expr.name);
      if (!validX64) {
        return `register '${expr.name}' is not a valid linux-x86_64 register`;
      }
    } else if (
      target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads"
    ) {
      if (expr.op === "entry_reg") {
        if (!isValidWasmLocalOnly(expr.name)) {
          return `entry_reg '${expr.name}' is not a valid ${target} local0..local255 local`;
        }
      } else if (!isValidWasmLocal(expr.name)) {
        return `register '${expr.name}' is not a valid ${target} local0..local255 or ret0..ret255 binding`;
      }
    }
    return null;
  }
  if (expr.op === "bin" || expr.op === "cmp") {
    return validateHintExprMachineRefs(expr.a, target) ?? validateHintExprMachineRefs(expr.b, target);
  }
  if (expr.op === "bitnot" || expr.op === "zext" || expr.op === "sext" || expr.op === "trunc" || expr.op === "not") {
    return validateHintExprMachineRefs(expr.x, target);
  }
  if (expr.op === "and" || expr.op === "or") {
    for (let i = 0; i < expr.args.length; i++) {
      const e = validateHintExprMachineRefs(expr.args[i] as SpecExpr, target);
      if (e !== null) return e;
    }
    return null;
  }
  if (expr.op === "ite") {
    return (
      validateHintExprMachineRefs(expr.cond, target) ??
      validateHintExprMachineRefs(expr.thenExpr, target) ??
      validateHintExprMachineRefs(expr.elseExpr, target)
    );
  }
  if (expr.op === "load") {
    return validateHintExprMachineRefs(expr.off, target);
  }
  if (expr.op === "quant") {
    return (
      validateHintExprMachineRefs(expr.lo, target) ??
      validateHintExprMachineRefs(expr.hi, target) ??
      validateHintExprMachineRefs(expr.body, target)
    );
  }
  if (expr.op === "fold_at") {
    return validateHintExprMachineRefs(expr.index, target);
  }
  if (expr.op === "frame_outside") {
    return validateHintExprMachineRefs(expr.off, target) ?? validateHintExprMachineRefs(expr.len, target);
  }
  if (expr.op === "frame_outside_many") {
    for (let i = 0; i < expr.regions.length; i++) {
      const reg = expr.regions[i]!;
      const errR = validateHintExprMachineRefs(reg.off, target) ?? validateHintExprMachineRefs(reg.len, target);
      if (errR !== null) return errR;
    }
    return null;
  }
  if (expr.op === "vec4f_lane" || expr.op === "vec2d_lane") {
    return validateHintExprMachineRefs(expr.x, target);
  }
  return null;
}

export function isValidWasmHexAddr(raw: string, allow64: boolean = false): boolean {
  if (!/^0x[0-9a-fA-F]+$/.test(raw)) return false;
  let digits = raw.slice(2);
  let i = 0;
  while (i < digits.length && digits.charCodeAt(i) === 0x30) i += 1;
  digits = digits.slice(i);
  return digits.length <= (allow64 ? 16 : 8);
}

function isValidWasmLocalOnly(name: string): boolean {
  if (!name.startsWith("local")) return false;
  const rest = name.slice(5);
  if (rest.length === 0 || !/^(?:0|[1-9][0-9]*)$/.test(rest)) return false;
  const idx = Number(rest);
  return Number.isInteger(idx) && idx >= 0 && idx < 256;
}

export function isValidWasmLocal(name: string): boolean {
  if (name.startsWith("ret")) {
    const rest = name.slice(3);
    if (rest.length === 0 || !/^(?:0|[1-9][0-9]*)$/.test(rest)) return false;
    const idx = Number(rest);
    return Number.isInteger(idx) && idx >= 0 && idx < 256;
  }
  return isValidWasmLocalOnly(name);
}

type JsonObj = { kind: "obj"; keys: string[]; values: JsonValue[] };

function asObj(v: JsonValue): JsonObj | null {
  return v.kind === "obj" ? v : null;
}

function asString(v: JsonValue | null): string | null {
  return v !== null && v.kind === "str" ? v.value : null;
}

function objGet(obj: JsonObj, key: string): JsonValue | null {
  for (let i = 0; i < obj.keys.length; i++) {
    if (obj.keys[i] === key) return obj.values[i] as JsonValue;
  }
  return null;
}

function findUnknownKey(obj: JsonObj, allowed: readonly string[]): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (allowed.indexOf(k) < 0) return k;
  }
  return null;
}

function parseOffset(v: JsonValue | null): number | null {
  if (v === null) return null;
  if (v.kind === "num") {
    if (!Number.isInteger(v.value) || v.value < 0 || v.value > 0x100_0000) return null;
    return v.value;
  }
  if (v.kind === "str") {
    const s = v.value.trim();
    if (!/^0x[0-9a-fA-F]+$/.test(s)) return null;
    const n = parseInt(s.slice(2), 16);
    if (!Number.isSafeInteger(n) || n < 0 || n > 0x100_0000) return null;
    return n;
  }
  return null;
}

/**
 * A binding value is either a plain location string, or an object that names a base
 * location plus one register or parameter to subtract from it. The object form exists so a
 * proof can bind a kernel whose ABI passes an end pointer and returns a pointer while the
 * spec speaks in offsets: `len = r12 - rdi`, `index = rdi - p`.
 */
function parseBindingValue(
  value: JsonValue | undefined,
  minusKey: "minus_reg" | "minus_param",
  primaryKey: "reg",
): { ok: true; loc: string; minus: string | null } | { ok: false; message: string } {
  if (value === undefined) return { ok: false, message: "missing binding" };
  const asString = () => (value.kind === "str" ? value.value : null);
  const plain = asString();
  if (plain !== null) return { ok: true, loc: plain, minus: null };
  const obj = value.kind === "obj" ? value : null;
  if (obj === null) return { ok: false, message: `must be a string or an object with '${primaryKey}' and optional '${minusKey}'` };
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (k !== primaryKey && k !== minusKey) {
      return { ok: false, message: `unexpected key '${k}'; allowed keys are '${primaryKey}' and '${minusKey}'` };
    }
  }
  const locRaw = objGet(obj, primaryKey);
  const loc = locRaw !== null && locRaw.kind === "str" ? locRaw.value : null;
  if (loc === null) return { ok: false, message: `'${primaryKey}' must be a string` };
  const minusRaw = objGet(obj, minusKey);
  if (minusRaw === null) return { ok: true, loc, minus: null };
  if (minusRaw.kind !== "str") return { ok: false, message: `'${minusKey}' must be a string` };
  return { ok: true, loc, minus: minusRaw.value };
}

function hasParam(spec: RoutineSpec, name: string): boolean {
  for (let i = 0; i < spec.params.length; i++) {
    if ((spec.params[i] as RoutineSpec["params"][number]).name === name) return true;
  }
  return false;
}

function hasReturn(spec: RoutineSpec, name: string): boolean {
  for (let i = 0; i < spec.returns.length; i++) {
    if ((spec.returns[i] as RoutineSpec["returns"][number]).name === name) return true;
  }
  return false;
}

function isValidHintLetIdent(name: string): boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/.test(name);
}

function inlineHintLetsWithBudget(
  expr: SpecExpr,
  letMap: Map<string, SpecExpr>,
  budget: { remaining: number },
): { ok: true; expr: SpecExpr } | { ok: false } {
  if (budget.remaining <= 0) return { ok: false };
  budget.remaining -= 1;

  switch (expr.op) {
    case "let": {
      const bound = letMap.get(expr.name);
      if (bound !== undefined) {
        return inlineHintLetsWithBudget(bound, letMap, budget);
      }
      return { ok: true, expr };
    }
    case "param":
    case "result":
    case "var":
    case "acc":
    case "elem":
    case "elem2":
    case "lit":
    case "mem_unchanged_all":
    case "reg":
    case "entry_reg":
    case "flag":
    case "vec_eq":
    case "vec_lane":
    case "vec_lane_sum":
      return { ok: true, expr };
    case "bitnot": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      return x.ok ? { ok: true, expr: { op: "bitnot", x: x.expr } } : x;
    }
    case "not": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      return x.ok ? { ok: true, expr: { op: "not", x: x.expr } } : x;
    }
    case "zext": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      return x.ok ? { ok: true, expr: { op: "zext", target: expr.target, x: x.expr } } : x;
    }
    case "sext": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      return x.ok ? { ok: true, expr: { op: "sext", target: expr.target, x: x.expr } } : x;
    }
    case "trunc": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      return x.ok ? { ok: true, expr: { op: "trunc", target: expr.target, x: x.expr } } : x;
    }
    case "bin": {
      const a = inlineHintLetsWithBudget(expr.a, letMap, budget);
      if (!a.ok) return a;
      const b = inlineHintLetsWithBudget(expr.b, letMap, budget);
      if (!b.ok) return b;
      return { ok: true, expr: { op: "bin", binOp: expr.binOp, a: a.expr, b: b.expr } };
    }
    case "cmp": {
      const a = inlineHintLetsWithBudget(expr.a, letMap, budget);
      if (!a.ok) return a;
      const b = inlineHintLetsWithBudget(expr.b, letMap, budget);
      if (!b.ok) return b;
      return { ok: true, expr: { op: "cmp", cmpOp: expr.cmpOp, a: a.expr, b: b.expr } };
    }
    case "and":
    case "or": {
      const outArgs: SpecExpr[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const arg = inlineHintLetsWithBudget(expr.args[i] as SpecExpr, letMap, budget);
        if (!arg.ok) return arg;
        outArgs.push(arg.expr);
      }
      return { ok: true, expr: { op: expr.op, args: outArgs } };
    }
    case "ite": {
      const c = inlineHintLetsWithBudget(expr.cond, letMap, budget);
      if (!c.ok) return c;
      const t = inlineHintLetsWithBudget(expr.thenExpr, letMap, budget);
      if (!t.ok) return t;
      const e = inlineHintLetsWithBudget(expr.elseExpr, letMap, budget);
      if (!e.ok) return e;
      return { ok: true, expr: { op: "ite", cond: c.expr, thenExpr: t.expr, elseExpr: e.expr } };
    }
    case "load": {
      const off = inlineHintLetsWithBudget(expr.off, letMap, budget);
      if (!off.ok) return off;
      return {
        ok: true,
        expr:
          expr.sort !== undefined
            ? { op: "load", width: expr.width, sort: expr.sort, mem: expr.mem, ptr: expr.ptr, off: off.expr }
            : { op: "load", width: expr.width, mem: expr.mem, ptr: expr.ptr, off: off.expr },
      };
    }
    case "quant": {
      const lo = inlineHintLetsWithBudget(expr.lo, letMap, budget);
      if (!lo.ok) return lo;
      const hi = inlineHintLetsWithBudget(expr.hi, letMap, budget);
      if (!hi.ok) return hi;
      const body = inlineHintLetsWithBudget(expr.body, letMap, budget);
      if (!body.ok) return body;
      return { ok: true, expr: { op: "quant", quant: expr.quant, varName: expr.varName, lo: lo.expr, hi: hi.expr, body: body.expr } };
    }
    case "fold_at": {
      const index = inlineHintLetsWithBudget(expr.index, letMap, budget);
      if (!index.ok) return index;
      return { ok: true, expr: { op: "fold_at", name: expr.name, index: index.expr } };
    }
    case "frame_outside": {
      const off = inlineHintLetsWithBudget(expr.off, letMap, budget);
      if (!off.ok) return off;
      const len = inlineHintLetsWithBudget(expr.len, letMap, budget);
      if (!len.ok) return len;
      return { ok: true, expr: { op: "frame_outside", ptr: expr.ptr, off: off.expr, len: len.expr } };
    }
    case "frame_outside_many": {
      const regions: { ptr: string; off: SpecExpr; len: SpecExpr }[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        const off = inlineHintLetsWithBudget(reg.off, letMap, budget);
        if (!off.ok) return off;
        const len = inlineHintLetsWithBudget(reg.len, letMap, budget);
        if (!len.ok) return len;
        regions.push({ ptr: reg.ptr, off: off.expr, len: len.expr });
      }
      return { ok: true, expr: { op: "frame_outside_many", regions } };
    }
    case "vec_broadcast_eq": {
      const value = inlineHintLetsWithBudget(expr.value, letMap, budget);
      if (!value.ok) return value;
      return { ok: true, expr: { op: "vec_broadcast_eq", reg: expr.reg, value: value.expr } };
    }
    case "fp_bin": {
      const a = inlineHintLetsWithBudget(expr.a, letMap, budget);
      if (!a.ok) return a;
      const b = inlineHintLetsWithBudget(expr.b, letMap, budget);
      if (!b.ok) return b;
      return { ok: true, expr: { op: "fp_bin", fpOp: expr.fpOp, sort: expr.sort, rm: expr.rm, a: a.expr, b: b.expr } };
    }
    case "fp_fma": {
      const a = inlineHintLetsWithBudget(expr.a, letMap, budget);
      if (!a.ok) return a;
      const b = inlineHintLetsWithBudget(expr.b, letMap, budget);
      if (!b.ok) return b;
      const c = inlineHintLetsWithBudget(expr.c, letMap, budget);
      if (!c.ok) return c;
      return { ok: true, expr: { op: "fp_fma", sort: expr.sort, rm: expr.rm, a: a.expr, b: b.expr, c: c.expr } };
    }
    case "fp_un": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "fp_un", fpOp: expr.fpOp, sort: expr.sort, rm: expr.rm, x: x.expr } };
    }
    case "fp_cmp": {
      const a = inlineHintLetsWithBudget(expr.a, letMap, budget);
      if (!a.ok) return a;
      const b = inlineHintLetsWithBudget(expr.b, letMap, budget);
      if (!b.ok) return b;
      return { ok: true, expr: { op: "fp_cmp", cmpOp: expr.cmpOp, sort: expr.sort, a: a.expr, b: b.expr } };
    }
    case "fp_pred": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "fp_pred", pred: expr.pred, sort: expr.sort, x: x.expr } };
    }
    case "fp_cast": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "fp_cast", kind: expr.kind, fromSort: expr.fromSort, toSort: expr.toSort, rm: expr.rm, x: x.expr } };
    }
    case "vec4f_lane": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "vec4f_lane", x: x.expr, lane: expr.lane } };
    }
    case "vec2d_lane": {
      const x = inlineHintLetsWithBudget(expr.x, letMap, budget);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "vec2d_lane", x: x.expr, lane: expr.lane } };
    }
    case "idx":
      return { ok: true, expr };
  }
}

function expandHintLets(
  expr: SpecExpr,
  letMap: Map<string, SpecExpr>,
  contextLabel: string,
): { ok: true; expr: SpecExpr } | { ok: false; code: string; message: string } {
  if (letMap.size === 0) return { ok: true, expr };
  const budget = { remaining: MAX_HINT_LET_EXPANDED_NODES };
  const res = inlineHintLetsWithBudget(expr, letMap, budget);
  if (!res.ok) {
    return {
      ok: false,
      code: "hints-too-large",
      message: `${contextLabel}: hint let expansion exceeds ${String(MAX_HINT_LET_EXPANDED_NODES)} AST nodes`,
    };
  }
  return res;
}

export function parseProofHints(text: string, spec: RoutineSpec): HintsParseResult {
  const parsed = parseJson(text);
  if (!parsed.ok) {
    return { ok: false, code: "hints-json-invalid", message: parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "hints-invalid", message: "proof hints root must be a JSON object" };
  }
  const unk = findUnknownKey(root, ALLOWED_ROOT_KEYS);
  if (unk !== null) {
    return { ok: false, code: "hints-unknown-key", message: `unknown proof hints key '${unk}'` };
  }
  if (asString(objGet(root, "schema")) !== HINTS_SCHEMA) {
    return { ok: false, code: "hints-schema-mismatch", message: `proof hints schema must be '${HINTS_SCHEMA}'` };
  }
  const targetRaw = asString(objGet(root, "target"));
  if (targetRaw === null || !isProofTarget(targetRaw)) {
    return {
      ok: false,
      code: "hints-unsupported-target",
      message: "proof hints target must be 'linux-x86_64', 'linux-aarch64', 'wasm32', 'wasm64', 'wasm32-threads', or 'wasm64-threads'",
    };
  }
  const target: ProofTarget = targetRaw;

  // Parse optional hint-local `lets` (strictly acyclic declaration order, no shadowing of spec
  // lets/params/returns, budgeted AST expansion to prevent exponential blowup).
  const hintLets: SpecLet[] = [];
  const hintLetMap = new Map<string, SpecExpr>();
  const rawLets = objGet(root, "lets");
  if (rawLets !== null) {
    const lObj = asObj(rawLets);
    if (lObj === null) {
      return { ok: false, code: "hints-invalid", message: "lets must be an object" };
    }
    if (lObj.keys.length > MAX_HINT_LETS) {
      return {
        ok: false,
        code: "hints-too-large",
        message: `lets count (${String(lObj.keys.length)}) exceeds cap of ${String(MAX_HINT_LETS)}`,
      };
    }
    const specReserved = new Set<string>();
    for (let i = 0; i < spec.lets.length; i++) specReserved.add((spec.lets[i] as SpecLet).name);
    for (let i = 0; i < spec.params.length; i++) specReserved.add((spec.params[i] as RoutineSpec["params"][number]).name);
    for (let i = 0; i < spec.returns.length; i++) specReserved.add((spec.returns[i] as RoutineSpec["returns"][number]).name);

    for (let i = 0; i < lObj.keys.length; i++) {
      const name = lObj.keys[i] as string;
      if (!isValidHintLetIdent(name)) {
        return { ok: false, code: "hints-invalid", message: `lets key '${name}' must be a valid identifier` };
      }
      if (specReserved.has(name) || hintLetMap.has(name)) {
        return {
          ok: false,
          code: "hints-duplicate-let",
          message: `hint let '${name}' duplicates or shadows a spec symbol or earlier hint let`,
        };
      }
      const checked = parseExprForHintsAnySort(lObj.values[i] as JsonValue, spec, hintLets);
      if (!checked.ok) {
        return { ok: false, code: checked.code, message: `lets['${name}']: ${checked.message}` };
      }
      const refErr = validateHintExprMachineRefs(checked.expr, target);
      if (refErr !== null) {
        return { ok: false, code: "hints-invalid", message: `lets['${name}']: ${refErr}` };
      }
      const expanded = expandHintLets(checked.expr, hintLetMap, `lets['${name}']`);
      if (!expanded.ok) return expanded;
      hintLets.push({ name, expr: expanded.expr, sort: checked.sort });
      hintLetMap.set(name, expanded.expr);
    }
  }

  const regBindings: RegBinding[] = [];
  const rawRegBindings = objGet(root, "reg_bindings");
  if (rawRegBindings !== null) {
    const rb = asObj(rawRegBindings);
    if (rb === null) {
      return { ok: false, code: "hints-invalid", message: "reg_bindings must be an object" };
    }
    const seenParamBase = new Map<string, string>();
    const seenStackSpans: { lo: number; hi: number; name: string }[] = [];
    const deltaEdges = new Map<string, string>();
    for (let i = 0; i < rb.keys.length; i++) {
      const pname = rb.keys[i] as string;
      const parsed = parseBindingValue(rb.values[i] as JsonValue, "minus_reg", "reg");
      if (!parsed.ok) {
        return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}']: ${parsed.message}` };
      }
      const rval = parsed.loc;
      if (!hasParam(spec, pname)) {
        return { ok: false, code: "hints-unknown-param", message: `reg_bindings names undeclared param '${pname}'` };
      }
      if (parsed.minus !== null) {
        if (target !== "linux-x86_64" && target !== "linux-aarch64") {
          return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}']: 'minus_reg' is only supported for linux-x86_64 and linux-aarch64` };
        }
        const regBase = target === "linux-aarch64" ? canonicalArm64RegBase(rval) : canonicalX64RegBase(rval);
        const minusBase = target === "linux-aarch64" ? canonicalArm64RegBase(parsed.minus) : canonicalX64RegBase(parsed.minus);
        const minusValid =
          target === "linux-aarch64"
            ? validateArm64LocForSort(parsed.minus, "u64", false).ok
            : validateX64LocForSort(parsed.minus, "u64", false).ok;
        if (!minusValid || regBase === null || minusBase === null) {
          return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}']: 'minus_reg' must be a valid 64-bit ${target} GPR` };
        }
        if (regBase === minusBase) {
          return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}']: 'minus_reg' must differ from 'reg'` };
        }
        for (let j = 0; j < spec.params.length; j++) {
          const sp = spec.params[j] as RoutineSpec["params"][number];
          if (sp.name !== pname) continue;
          if (sp.kind !== "int" || sp.sort !== "u64") {
            return {
              ok: false,
              code: "hints-invalid-reg",
              message: `reg_bindings['${pname}']: a 'minus_reg' binding needs a u64 integer parameter`,
            };
          }
          break;
        }
      }
      const isWasmHintTarget =
        target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads";
      const isWasm64HintTarget = target === "wasm64" || target === "wasm64-threads";
      const parsedExt = rval !== null ? parseExtendedParamLoc(rval) : null;
      const validLoc =
        rval !== null &&
        (isWasmHintTarget
          ? isValidWasmLocal(rval) || isValidWasmHexAddr(rval, isWasm64HintTarget)
          : target === "linux-aarch64"
            ? isValidArm64Reg(rval) ||
              (parsed.minus === null && (isValidArm64FpReg(rval) || isStackParamLoc(parsedExt)))
            : isValidX64Reg(rval) ||
              (parsed.minus === null && (isValidX64FpReg(rval) || parsedExt !== null)));
      if (!validLoc || rval === null) {
        return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}'] must be a valid ${target} binding` };
      }
      if (isWasmHintTarget) {
        const key = rval.startsWith("0x")
          ? "addr:" + rval.toLowerCase()
          : rval.startsWith("local")
            ? "local:" + String(Number(rval.slice(5)))
            : "wasm:" + rval;
        const prev = seenParamBase.get(key);
        if (prev !== undefined && !rval.startsWith("0x")) {
          return {
            ok: false,
            code: "hints-duplicate-reg",
            message: `reg_bindings maps both '${prev}' and '${pname}' to wasm local '${rval}'`,
          };
        }
        seenParamBase.set(key, pname);
      } else if (target === "linux-aarch64") {
        if (isStackParamLoc(parsedExt)) {
          const sw = extendedStackLocWidth(parsedExt) as 1 | 4 | 8;
          const overlap = findOverlappingStackSpan(seenStackSpans, parsedExt.disp, parsedExt.disp + sw);
          if (overlap !== null) {
            return {
              ok: false,
              code: "hints-duplicate-reg",
              message: `reg_bindings maps both '${overlap}' and '${pname}' to overlapping stack location '${rval}'`,
            };
          }
          const reqSort = extendedStackLocSort(parsedExt) as SpecSort;
          for (let j = 0; j < spec.params.length; j++) {
            const sp = spec.params[j] as RoutineSpec["params"][number];
            if (sp.name !== pname) continue;
            if (sp.abiReg !== undefined) {
              return {
                ok: false,
                code: "hints-contract-mismatch",
                message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${sp.abiReg}'`,
              };
            }
            const pSort: SpecSort = sp.kind === "ptr" ? "u64" : sp.sort;
            if (pSort !== reqSort) {
              return {
                ok: false,
                code: "hints-reg-sort-mismatch",
                message: `reg_bindings['${pname}']: '${rval}' requires a ${reqSort} parameter`,
              };
            }
            break;
          }
          seenStackSpans.push({ lo: parsedExt.disp, hi: parsedExt.disp + sw, name: pname });
          seenParamBase.set(parsedExt.key, pname);
          regBindings.push({ param: pname, reg: rval });
          continue;
        }
        const fpBase = canonicalArm64FpRegBase(rval);
        const gprBase = canonicalArm64RegBase(rval);
        const base = fpBase ?? gprBase;
        if (base === null) {
          return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}'] must be a valid AArch64 GPR or FP register` };
        }
        const prev = seenParamBase.get(base);
        if (prev !== undefined) {
          return {
            ok: false,
            code: "hints-duplicate-reg",
            message: `reg_bindings maps both '${prev}' and '${pname}' to architectural register '${base}'`,
          };
        }
        for (let j = 0; j < spec.params.length; j++) {
          const sp = spec.params[j] as RoutineSpec["params"][number];
          if (sp.name !== pname) continue;
          const pSort: SpecSort = sp.kind === "ptr" ? "u64" : sp.sort;
          if (sp.abiReg !== undefined && parsed.minus !== null) {
            return {
              ok: false,
              code: "hints-contract-mismatch",
              message: `reg_bindings['${pname}']: 'minus_reg' cannot be applied to a parameter the contract pins to '${sp.abiReg}'`,
            };
          }
          if (sp.abiReg !== undefined) {
            if (pSort === "f32" || pSort === "f64" || pSort === "vec4f") {
              const cFp = canonicalArm64FpRegBase(sp.abiReg);
              if (cFp !== null && fpBase !== cFp) {
                return {
                  ok: false,
                  code: "hints-contract-mismatch",
                  message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${sp.abiReg}'`,
                };
              }
            } else {
              const cBase = canonicalArm64RegBase(sp.abiReg);
              const expectedReg = cBase !== null ? arm64SubRegForSort(cBase, pSort) : null;
              if (expectedReg !== null && rval !== expectedReg) {
                return {
                  ok: false,
                  code: "hints-contract-mismatch",
                  message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${expectedReg}' (from '${sp.abiReg}')`,
                };
              }
            }
          }
          const sortCheck = validateArm64LocForSort(rval, pSort, false);
          if (!sortCheck.ok) {
            return {
              ok: false,
              code: "hints-reg-sort-mismatch",
              message: `reg_bindings['${pname}']: ${sortCheck.message}`,
            };
          }
          break;
        }
        seenParamBase.set(base, pname);
        if (parsed.minus !== null) {
          deltaEdges.set(base, canonicalArm64RegBase(parsed.minus) as string);
        }
      } else {
        if (parsedExt !== null) {
          const sw = extendedStackLocWidth(parsedExt);
          if (sw !== null && isStackParamLoc(parsedExt)) {
            const overlap = findOverlappingStackSpan(seenStackSpans, parsedExt.disp, parsedExt.disp + sw);
            if (overlap !== null) {
              return {
                ok: false,
                code: "hints-duplicate-reg",
                message: `reg_bindings maps both '${overlap}' and '${pname}' to overlapping stack location '${rval}'`,
              };
            }
          } else {
            const prev = seenParamBase.get(parsedExt.key);
            if (prev !== undefined) {
              return {
                ok: false,
                code: "hints-duplicate-reg",
                message: `reg_bindings maps both '${prev}' and '${pname}' to location '${parsedExt.key}'`,
              };
            }
          }
          for (let j = 0; j < spec.params.length; j++) {
            const sp = spec.params[j] as RoutineSpec["params"][number];
            if (sp.name !== pname) continue;
            if (sp.abiReg !== undefined) {
              return {
                ok: false,
                code: "hints-contract-mismatch",
                message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${sp.abiReg}'`,
              };
            }
            if (parsedExt.kind === "vec_lut16") {
              if (sp.kind !== "ptr" || sp.fixedSpan !== 16) {
                return {
                  ok: false,
                  code: "hints-reg-sort-mismatch",
                  message: `reg_bindings['${pname}']: '${rval}' requires a pointer parameter with fixed_span 16`,
                };
              }
            } else if (isStackParamLoc(parsedExt)) {
              const reqSort = extendedStackLocSort(parsedExt) as SpecSort;
              const pSort: SpecSort = sp.kind === "ptr" ? "u64" : sp.sort;
              if (pSort !== reqSort) {
                return {
                  ok: false,
                  code: "hints-reg-sort-mismatch",
                  message: `reg_bindings['${pname}']: '${rval}' requires a ${reqSort} parameter`,
                };
              }
            } else {
              if (sp.kind !== "int" || sp.sort !== "u8") {
                return {
                  ok: false,
                  code: "hints-reg-sort-mismatch",
                  message: `reg_bindings['${pname}']: '${rval}' requires a u8 integer parameter`,
                };
              }
            }
            break;
          }
          if (sw !== null && isStackParamLoc(parsedExt)) {
            seenStackSpans.push({ lo: parsedExt.disp, hi: parsedExt.disp + sw, name: pname });
          }
          seenParamBase.set(parsedExt.key, pname);
        } else {
          const fpBase = canonicalX64FpRegBase(rval);
          const gprBase = canonicalX64RegBase(rval);
          const base = fpBase ?? gprBase;
          if (base === null) {
            return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}'] must be a valid x86-64 GPR or XMM register` };
          }
          const prev = seenParamBase.get(base);
          if (prev !== undefined) {
            return {
              ok: false,
              code: "hints-duplicate-reg",
              message: `reg_bindings maps both '${prev}' and '${pname}' to architectural register '${base}'`,
            };
          }
          for (let j = 0; j < spec.params.length; j++) {
            const sp = spec.params[j] as RoutineSpec["params"][number];
            if (sp.name !== pname) continue;
            const pSort: SpecSort = sp.kind === "ptr" ? "u64" : sp.sort;
            if (sp.abiReg !== undefined && parsed.minus !== null) {
              return {
                ok: false,
                code: "hints-contract-mismatch",
                message: `reg_bindings['${pname}']: 'minus_reg' cannot be applied to a parameter the contract pins to '${sp.abiReg}'`,
              };
            }
            if (sp.abiReg !== undefined) {
              if (pSort === "f32" || pSort === "f64" || pSort === "vec4f") {
                const cFp = canonicalX64FpRegBase(sp.abiReg);
                if (cFp !== null && fpBase !== cFp) {
                  return {
                    ok: false,
                    code: "hints-contract-mismatch",
                    message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${sp.abiReg}'`,
                  };
                }
              } else {
                const cBase = canonicalX64RegBase(sp.abiReg);
                const expectedReg = cBase !== null ? subRegForSort(cBase, pSort) : null;
                if (expectedReg !== null && rval !== expectedReg) {
                  return {
                    ok: false,
                    code: "hints-contract-mismatch",
                    message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${expectedReg}' (from '${sp.abiReg}')`,
                  };
                }
              }
            }
            const sortCheck = validateX64LocForSort(rval, pSort, false);
            if (!sortCheck.ok) {
              return {
                ok: false,
                code: "hints-reg-sort-mismatch",
                message: `reg_bindings['${pname}']: ${sortCheck.message}`,
              };
            }
            break;
          }
          seenParamBase.set(base, pname);
          if (parsed.minus !== null) {
            deltaEdges.set(base, canonicalX64RegBase(parsed.minus) as string);
          }
        }
      }
      regBindings.push(parsed.minus === null ? { param: pname, reg: rval } : { param: pname, reg: rval, minusReg: parsed.minus });
    }
    const cycleReg = findDeltaRegCycle(deltaEdges);
    if (cycleReg !== null) {
      return {
        ok: false,
        code: "hints-invalid-reg",
        message: `reg_bindings: cyclic 'minus_reg' delta bindings involving register '${cycleReg}'`,
      };
    }
  }

  const retBindings: RetBinding[] = [];
  const rawRetBindings = objGet(root, "ret_bindings");
  if (rawRetBindings !== null) {
    const retObj = asObj(rawRetBindings);
    if (retObj === null) {
      return { ok: false, code: "hints-invalid", message: "ret_bindings must be an object" };
    }
    const seenRetLoc = new Map<string, string>();
    const seenRetStackSpans: { lo: number; hi: number; name: string }[] = [];
    for (let i = 0; i < retObj.keys.length; i++) {
      const rname = retObj.keys[i] as string;
      const parsedRet = parseBindingValue(retObj.values[i] as JsonValue, "minus_param", "reg");
      if (!parsedRet.ok) {
        return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}']: ${parsedRet.message}` };
      }
      const lval = parsedRet.loc;
      if (!hasReturn(spec, rname)) {
        return { ok: false, code: "hints-unknown-result", message: `ret_bindings names undeclared result '${rname}'` };
      }
      if (parsedRet.minus !== null) {
        if (target !== "linux-x86_64" && target !== "linux-aarch64") {
          return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}']: 'minus_param' is only supported for linux-x86_64 and linux-aarch64` };
        }
        if ((target === "linux-x86_64" && isValidX64Flag(lval)) || (target === "linux-aarch64" && isValidArm64Flag(lval))) {
          return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}']: 'minus_param' cannot be applied to a flag` };
        }
        if (!hasParam(spec, parsedRet.minus)) {
          return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}']: 'minus_param' names undeclared param '${parsedRet.minus}'` };
        }
        for (let j = 0; j < spec.returns.length; j++) {
          const sr = spec.returns[j] as RoutineSpec["returns"][number];
          if (sr.name !== rname) continue;
          if (sr.sort !== "u64") {
            return {
              ok: false,
              code: "hints-invalid-reg",
              message: `ret_bindings['${rname}']: a 'minus_param' binding needs a u64 result`,
            };
          }
          break;
        }
      }
      const isWasmRetTarget =
        target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads";
      const retStackLoc =
        lval !== null && parsedRet.minus === null ? parseExtendedParamLoc(lval) : null;
      const isRetStack = isStackParamLoc(retStackLoc);
      const validRet =
        lval !== null &&
        (isWasmRetTarget
          ? isValidWasmLocal(lval)
          : target === "linux-aarch64"
            ? isValidArm64Reg(lval) || isValidArm64FpReg(lval) || isValidArm64Flag(lval) || isRetStack
            : isValidX64Reg(lval) || isValidX64FpReg(lval) || isValidX64Flag(lval) || isRetStack);
      if (!validRet || lval === null) {
        return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}'] must be a valid ${target} result binding` };
      }
      let locKey: string;
      if (isRetStack && retStackLoc !== null) {
        const sw = extendedStackLocWidth(retStackLoc) as 1 | 4 | 8;
        const overlap = findOverlappingStackSpan(seenRetStackSpans, retStackLoc.disp, retStackLoc.disp + sw);
        if (overlap !== null) {
          return {
            ok: false,
            code: "hints-duplicate-reg",
            message: `ret_bindings maps both '${overlap}' and '${rname}' to overlapping stack location '${lval}'`,
          };
        }
        locKey = retStackLoc.key;
      } else if (isWasmRetTarget) {
        locKey = lval.startsWith("local") ? "wasm:local" + String(Number(lval.slice(5))) : "wasm:" + lval;
      } else if (target === "linux-aarch64") {
        const cf = canonicalArm64Flag(lval);
        locKey =
          cf !== null
            ? "flag:" + cf
            : "reg:" + (canonicalArm64FpRegBase(lval) ?? canonicalArm64RegBase(lval) ?? lval);
      } else {
        locKey = isValidX64Flag(lval)
          ? "flag:" + lval
          : "reg:" + (canonicalX64FpRegBase(lval) ?? canonicalX64RegBase(lval) ?? lval);
      }
      const prevRet = seenRetLoc.get(locKey);
      if (prevRet !== undefined) {
        return {
          ok: false,
          code: "hints-duplicate-reg",
          message: `ret_bindings maps both '${prevRet}' and '${rname}' to '${lval}'`,
        };
      }
      if (target === "linux-x86_64") {
        for (let j = 0; j < spec.returns.length; j++) {
          const sr = spec.returns[j] as RoutineSpec["returns"][number];
          if (sr.name !== rname) continue;
          if (sr.abiReg !== undefined && parsedRet.minus !== null) {
            // A contract pins this result's register; a difference there would redefine the
            // proved value instead of reading it, so deltas are refused for pinned results.
            return {
              ok: false,
              code: "hints-contract-mismatch",
              message: `ret_bindings['${rname}']: 'minus_param' cannot be applied to a result the contract pins to '${sr.abiReg}'`,
            };
          }
          if (sr.abiReg !== undefined) {
            if (isRetStack) {
              return {
                ok: false,
                code: "hints-contract-mismatch",
                message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${sr.abiReg}'`,
              };
            }
            if (sr.sort === "f32" || sr.sort === "f64" || sr.sort === "vec4f") {
              const cFp = canonicalX64FpRegBase(sr.abiReg);
              if (cFp !== null && canonicalX64FpRegBase(lval) !== cFp) {
                return {
                  ok: false,
                  code: "hints-contract-mismatch",
                  message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${sr.abiReg}'`,
                };
              }
            } else {
              const cBase = canonicalX64RegBase(sr.abiReg);
              const expectedLoc = cBase !== null ? subRegForSort(cBase, sr.sort) : null;
              if (expectedLoc !== null && lval !== expectedLoc) {
                return {
                  ok: false,
                  code: "hints-contract-mismatch",
                  message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${expectedLoc}' (from '${sr.abiReg}')`,
                };
              }
            }
          }
          const reqStackSort = isRetStack && retStackLoc !== null ? extendedStackLocSort(retStackLoc) : null;
          const sortCheck =
            reqStackSort !== null
              ? sr.sort === reqStackSort
                ? { ok: true as const, key: locKey }
                : { ok: false as const, message: `'${lval}' requires a ${reqStackSort} result` }
              : validateX64LocForSort(lval, sr.sort, true);
          if (!sortCheck.ok) {
            return {
              ok: false,
              code: "hints-reg-sort-mismatch",
              message: `ret_bindings['${rname}']: ${sortCheck.message}`,
            };
          }
          break;
        }
      } else if (target === "linux-aarch64") {
        for (let j = 0; j < spec.returns.length; j++) {
          const sr = spec.returns[j] as RoutineSpec["returns"][number];
          if (sr.name !== rname) continue;
          if (sr.abiReg !== undefined && parsedRet.minus !== null) {
            return {
              ok: false,
              code: "hints-contract-mismatch",
              message: `ret_bindings['${rname}']: 'minus_param' cannot be applied to a result the contract pins to '${sr.abiReg}'`,
            };
          }
          if (sr.abiReg !== undefined) {
            if (isRetStack) {
              return {
                ok: false,
                code: "hints-contract-mismatch",
                message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${sr.abiReg}'`,
              };
            }
            if (sr.sort === "f32" || sr.sort === "f64" || sr.sort === "vec4f") {
              const cFp = canonicalArm64FpRegBase(sr.abiReg);
              if (cFp !== null && canonicalArm64FpRegBase(lval) !== cFp) {
                return {
                  ok: false,
                  code: "hints-contract-mismatch",
                  message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${sr.abiReg}'`,
                };
              }
            } else {
              const cBase = canonicalArm64RegBase(sr.abiReg);
              const expectedLoc = cBase !== null ? arm64SubRegForSort(cBase, sr.sort) : null;
              if (expectedLoc !== null && lval !== expectedLoc) {
                return {
                  ok: false,
                  code: "hints-contract-mismatch",
                  message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${expectedLoc}' (from '${sr.abiReg}')`,
                };
              }
            }
          }
          const reqStackSort = isRetStack && retStackLoc !== null ? extendedStackLocSort(retStackLoc) : null;
          const sortCheck =
            reqStackSort !== null
              ? sr.sort === reqStackSort
                ? { ok: true as const, key: locKey }
                : { ok: false as const, message: `'${lval}' requires a ${reqStackSort} result` }
              : validateArm64LocForSort(lval, sr.sort, true);
          if (!sortCheck.ok) {
            return {
              ok: false,
              code: "hints-reg-sort-mismatch",
              message: `ret_bindings['${rname}']: ${sortCheck.message}`,
            };
          }
          break;
        }
      }
      if (isRetStack && retStackLoc !== null) {
        const sw = extendedStackLocWidth(retStackLoc) as 1 | 4 | 8;
        seenRetStackSpans.push({ lo: retStackLoc.disp, hi: retStackLoc.disp + sw, name: rname });
      }
      seenRetLoc.set(locKey, rname);
      retBindings.push(
        parsedRet.minus === null ? { result: rname, loc: lval } : { result: rname, loc: lval, minusParam: parsedRet.minus },
      );
    }
  }

  const retExprs: RetExprBinding[] = [];
  const rawRetExprs = objGet(root, "ret_exprs");
  if (rawRetExprs !== null) {
    if (spec.contractId !== null) {
      return { ok: false, code: "hints-contract-mismatch", message: "ret_exprs is forbidden on contract-backed routines" };
    }
    const reObj = asObj(rawRetExprs);
    if (reObj === null) {
      return { ok: false, code: "hints-invalid", message: "ret_exprs must be an object" };
    }
    for (let i = 0; i < reObj.keys.length; i++) {
      const rname = reObj.keys[i] as string;
      if (!hasReturn(spec, rname)) {
        return { ok: false, code: "hints-unknown-result", message: `ret_exprs names undeclared result '${rname}'` };
      }
      if (retBindings.some((rb) => rb.result === rname)) {
        return { ok: false, code: "hints-duplicate-reg", message: `result '${rname}' cannot appear in both ret_bindings and ret_exprs` };
      }
      let expectedSort: SpecSort | null = null;
      for (let j = 0; j < spec.returns.length; j++) {
        const sr = spec.returns[j] as RoutineSpec["returns"][number];
        if (sr.name !== rname) continue;
        if (sr.abiReg !== undefined) {
          return { ok: false, code: "hints-contract-mismatch", message: `ret_exprs['${rname}'] conflicts with contract register '${sr.abiReg}'` };
        }
        expectedSort = sr.sort;
        break;
      }
      const parsedExpr = parseExprForHints(reObj.values[i] as JsonValue, spec, expectedSort ?? "u64", hintLets);
      if (!parsedExpr.ok) return parsedExpr;
      const expandedExpr = expandHintLets(parsedExpr.expr, hintLetMap, `ret_exprs['${rname}']`);
      if (!expandedExpr.ok) return expandedExpr;
      const obsRes = validateRetExprObservation(expandedExpr.expr);
      if (!obsRes.ok) {
        return { ok: false, code: obsRes.code, message: `ret_exprs['${rname}']: ${obsRes.message}` };
      }
      const exprRefErr = validateHintExprMachineRefs(expandedExpr.expr, target);
      if (exprRefErr !== null) {
        return { ok: false, code: "hints-invalid", message: `ret_exprs['${rname}']: ${exprRefErr}` };
      }
      retExprs.push({ result: rname, expr: expandedExpr.expr });
    }
  }

  let forallStride: number | null = null;
  const rawStride = objGet(root, "forall_stride");
  if (rawStride !== null) {
    const n = rawStride.kind === "num" ? rawStride.value : null;
    if (n === null || !Number.isInteger(n) || n < 1 || n > 256) {
      return { ok: false, code: "hints-invalid", message: "forall_stride must be an integer in [1, 256]" };
    }
    forallStride = n;
  }

  const invariants: HintInvariant[] = [];
  const rawInvs = objGet(root, "invariants");
  if (rawInvs !== null) {
    if (rawInvs.kind !== "arr") {
      return { ok: false, code: "hints-invalid", message: "invariants must be an array" };
    }
    if (rawInvs.items.length > MAX_CUTPOINTS) {
      return { ok: false, code: "hints-invalid", message: `invariants count (${String(rawInvs.items.length)}) exceeds cap of ${String(MAX_CUTPOINTS)}` };
    }
    const seenOffsets = new Set<number>();
    for (let i = 0; i < rawInvs.items.length; i++) {
      const item = asObj(rawInvs.items[i] as JsonValue);
      if (item === null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}] must be an object` };
      }
      const iu = findUnknownKey(item, ALLOWED_INV_KEYS);
      if (iu !== null) {
        return { ok: false, code: "hints-unknown-key", message: `unknown key '${iu}' in invariants[${String(i)}]` };
      }
      const off = parseOffset(objGet(item, "offset"));
      if (off === null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].offset must be a non-negative int or 0x hex` };
      }
      if (seenOffsets.has(off)) {
        return { ok: false, code: "hints-invalid", message: `duplicate invariant offset 0x${off.toString(16)}` };
      }
      seenOffsets.add(off);
      let label: string | null = null;
      const rawLabel = objGet(item, "label");
      if (rawLabel !== null && rawLabel.kind !== "null") {
        const ls = asString(rawLabel);
        if (ls === null || ls.length === 0) {
          return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].label must be a non-empty string` };
        }
        label = ls;
      }
      const rawExpr = objGet(item, "expr");
      if (rawExpr === null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}] missing 'expr'` };
      }
      const exprRes = parseExprForHints(rawExpr, spec, "bool", hintLets);
      if (!exprRes.ok) {
        return { ok: false, code: exprRes.code, message: `invariants[${String(i)}].expr: ${exprRes.message}` };
      }
      const exprExp = expandHintLets(exprRes.expr, hintLetMap, `invariants[${String(i)}].expr`);
      if (!exprExp.ok) return exprExp;
      const exprRefErr = validateHintExprMachineRefs(exprExp.expr, target);
      if (exprRefErr !== null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].expr: ${exprRefErr}` };
      }
      let ranking: SpecExpr | null = null;
      const rawRank = objGet(item, "ranking");
      if (rawRank !== null && rawRank.kind !== "null") {
        const rRes = parseExprForHints(rawRank, spec, "u64", hintLets);
        if (!rRes.ok) {
          return { ok: false, code: rRes.code, message: `invariants[${String(i)}].ranking: ${rRes.message}` };
        }
        const rankExp = expandHintLets(rRes.expr, hintLetMap, `invariants[${String(i)}].ranking`);
        if (!rankExp.ok) return rankExp;
        const rankRefErr = validateHintExprMachineRefs(rankExp.expr, target);
        if (rankRefErr !== null) {
          return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].ranking: ${rankRefErr}` };
        }
        ranking = rankExp.expr;
      }
      let unroll: number | null = null;
      const rawUnroll = objGet(item, "unroll");
      if (rawUnroll !== null) {
        const n = rawUnroll.kind === "num" ? rawUnroll.value : null;
        if (n === null || !Number.isInteger(n) || n < 1 || n > 256) {
          return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].unroll must be an integer in [1, 256]` };
        }
        unroll = n;
      }
      invariants.push(unroll === null ? { label, offset: off, expr: exprExp.expr, ranking } : { label, offset: off, expr: exprExp.expr, ranking, unroll });
    }
  }

  let autoFrame = false;
  const rawAutoFrame = objGet(root, "auto_frame");
  if (rawAutoFrame !== null) {
    if (rawAutoFrame.kind !== "bool") {
      return { ok: false, code: "hints-invalid", message: "auto_frame must be a boolean" };
    }
    autoFrame = rawAutoFrame.value;
  }

  let recursionRanking: SpecExpr | null = null;
  const rawRecRank = objGet(root, "recursion_ranking");
  if (rawRecRank !== null && rawRecRank.kind !== "null") {
    if (target !== "wasm32" && target !== "wasm64") {
      return {
        ok: false,
        code: "hints-invalid",
        message: "recursion_ranking is currently supported only for wasm32 and wasm64 targets",
      };
    }
    const rrChecked = parseExprForHintsAnySort(rawRecRank, spec, hintLets);
    if (!rrChecked.ok) {
      return { ok: false, code: rrChecked.code, message: `recursion_ranking: ${rrChecked.message}` };
    }
    if (rrChecked.sort !== "u8" && rrChecked.sort !== "u32" && rrChecked.sort !== "u64") {
      return {
        ok: false,
        code: "hints-type-error",
        message: `recursion_ranking must have unsigned bitvector sort u8, u32, or u64, got '${rrChecked.sort}'`,
      };
    }
    const rrExp = expandHintLets(rrChecked.expr, hintLetMap, "recursion_ranking");
    if (!rrExp.ok) return rrExp;
    const rrErr = validateRecursionRankingExpr(rrExp.expr);
    if (rrErr !== null) {
      return { ok: false, code: "hints-invalid", message: `recursion_ranking: ${rrErr}` };
    }
    recursionRanking = rrExp.expr;
  }

  return {
    ok: true,
    hints: {
      schema: HINTS_SCHEMA,
      target,
      regBindings,
      retBindings,
      ...(retExprs.length > 0 ? { retExprs } : {}),
      invariants,
      autoFrame,
      ...(forallStride === null ? {} : { forallStride }),
      ...(recursionRanking === null ? {} : { recursionRanking }),
    },
  };
}

function validateRecursionRankingExpr(expr: SpecExpr): string | null {
  switch (expr.op) {
    case "lit":
    case "param":
    case "var":
    case "let":
      return null;
    case "result":
      return "cannot reference return values ('result')";
    case "reg":
    case "entry_reg":
    case "flag":
    case "vec_broadcast_eq":
    case "vec_eq":
    case "vec_lane":
    case "vec_lane_sum":
      return `cannot reference machine register/flag '${expr.op}'`;
    case "frame_outside":
    case "mem_unchanged_all":
      return `cannot contain '${expr.op}'`;
    case "load":
      if (expr.mem !== "pre") {
        return "memory loads in recursion_ranking must use mem='pre'";
      }
      return validateRecursionRankingExpr(expr.off);
    case "bitnot":
    case "not":
    case "zext":
    case "sext":
    case "trunc":
      return validateRecursionRankingExpr(expr.x);
    case "bin":
    case "cmp": {
      const aErr = validateRecursionRankingExpr(expr.a);
      return aErr !== null ? aErr : validateRecursionRankingExpr(expr.b);
    }
    case "and":
    case "or": {
      for (let i = 0; i < expr.args.length; i++) {
        const e = validateRecursionRankingExpr(expr.args[i] as SpecExpr);
        if (e !== null) return e;
      }
      return null;
    }
    case "ite": {
      const c = validateRecursionRankingExpr(expr.cond);
      if (c !== null) return c;
      const t = validateRecursionRankingExpr(expr.thenExpr);
      return t !== null ? t : validateRecursionRankingExpr(expr.elseExpr);
    }
    case "quant": {
      const lo = validateRecursionRankingExpr(expr.lo);
      if (lo !== null) return lo;
      const hi = validateRecursionRankingExpr(expr.hi);
      return hi !== null ? hi : validateRecursionRankingExpr(expr.body);
    }
    case "fold_at":
      return validateRecursionRankingExpr(expr.index);
    default:
      return `unsupported expression op '${expr.op}' in recursion_ranking`;
  }
}

/**
 * Computes the transitive set of `spec.folds` names referenced via `fold_at` from
 * `spec.requires`, `spec.ensures`, `spec.lets`, or `hints` (`invariants`, `retExprs`,
 * `recursionRanking`, `calleeSummaries`). Unused folds are omitted completely from SMT
 * emission so they cannot inject assumptions, declarations, or obligations.
 */
export function collectUsedFoldNames(spec: RoutineSpec, hints: ProofHints | null): Set<string> {
  const used = new Set<string>();
  for (let i = 0; i < spec.requires.length; i++) {
    collectReferencedFoldsInExpr(spec.requires[i]!, used);
  }
  for (let i = 0; i < spec.ensures.length; i++) {
    collectReferencedFoldsInExpr(spec.ensures[i]!, used);
  }
  for (let i = 0; i < spec.lets.length; i++) {
    collectReferencedFoldsInExpr(spec.lets[i]!.expr, used);
  }
  if (hints !== null) {
    for (let i = 0; i < hints.invariants.length; i++) {
      const inv = hints.invariants[i]!;
      collectReferencedFoldsInExpr(inv.expr, used);
      if (inv.ranking !== null) collectReferencedFoldsInExpr(inv.ranking, used);
    }
    if (hints.retExprs !== undefined) {
      for (let i = 0; i < hints.retExprs.length; i++) {
        collectReferencedFoldsInExpr(hints.retExprs[i]!.expr, used);
      }
    }
    if (hints.recursionRanking !== undefined && hints.recursionRanking !== null) {
      collectReferencedFoldsInExpr(hints.recursionRanking, used);
    }
    if (hints.calleeSummaries !== undefined) {
      for (let i = 0; i < hints.calleeSummaries.length; i++) {
        const cs = hints.calleeSummaries[i]!;
        for (let j = 0; j < cs.requires.length; j++) collectReferencedFoldsInExpr(cs.requires[j]!, used);
        for (let j = 0; j < cs.ensures.length; j++) collectReferencedFoldsInExpr(cs.ensures[j]!, used);
      }
    }
  }
  // Fixed-point closure across fold count/init/step expressions.
  const foldByName = new Map<string, SpecFold>();
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    foldByName.set(f.name, f);
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const name of [...used]) {
      const f = foldByName.get(name);
      if (f === undefined) continue;
      const before = used.size;
      collectReferencedFoldsInExpr(foldCountSpecExpr(f), used);
      collectReferencedFoldsInExpr(f.init, used);
      collectReferencedFoldsInExpr(f.step, used);
      if (used.size > before) changed = true;
    }
  }
  return used;
}

/**
 * Maps each fold referenced before postconditions to the earliest premise stage at which
 * it is evaluated: `-1` if referenced by `spec.lets` (evaluated before `spec.requires`),
 * or `k >= 0` if first referenced by `spec.requires[k]`. Folds absent from the map are
 * referenced only in postconditions / invariants, so their count-bound and definedness
 * obligations may soundly use all `spec.requires`.
 */
export function computeFoldEarliestRequiresUse(spec: RoutineSpec): Map<string, number> {
  const earliest = new Map<string, number>();
  const record = (name: string, stage: number): boolean => {
    const prev = earliest.get(name);
    if (prev === undefined || stage < prev) {
      earliest.set(name, stage);
      return true;
    }
    return false;
  };
  const letRefs = new Set<string>();
  for (let i = 0; i < spec.lets.length; i++) {
    collectReferencedFoldsInExpr(spec.lets[i]!.expr, letRefs);
  }
  for (const name of letRefs) record(name, -1);
  for (let i = 0; i < spec.requires.length; i++) {
    const reqRefs = new Set<string>();
    collectReferencedFoldsInExpr(spec.requires[i]!, reqRefs);
    for (const name of reqRefs) record(name, i);
  }
  const foldByName = new Map<string, SpecFold>();
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    foldByName.set(f.name, f);
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, stage] of [...earliest.entries()]) {
      const f = foldByName.get(name);
      if (f === undefined) continue;
      const deps = new Set<string>();
      collectReferencedFoldsInExpr(foldCountSpecExpr(f), deps);
      collectReferencedFoldsInExpr(f.init, deps);
      collectReferencedFoldsInExpr(f.step, deps);
      for (const d of deps) {
        if (record(d, stage)) changed = true;
      }
    }
  }
  return earliest;
}

/**
 * Computes the transitive set of fold names referenced by `extraExpr`, `spec.lets`,
 * and active `spec.requires[0 .. reqLimit - 1]` (where `reqStage === null` means all
 * `spec.requires`, and `reqStage < 0` means none). Used to include only the fold axioms
 * genuinely needed by a count-safety / count-bound VC (preserving fold-dependent
 * `spec.requires` while omitting an unrelated fold's own quantified step axiom).
 */
export function collectFoldsReferencedByPremiseStage(
  spec: RoutineSpec,
  extraExpr: SpecExpr | null,
  reqStage: number | null,
): Set<string> {
  const needed = new Set<string>();
  if (extraExpr !== null) {
    collectReferencedFoldsInExpr(extraExpr, needed);
  }
  for (let i = 0; i < spec.lets.length; i++) {
    collectReferencedFoldsInExpr(spec.lets[i]!.expr, needed);
  }
  const reqLimit = reqStage === null ? spec.requires.length : Math.max(0, Math.min(reqStage, spec.requires.length));
  for (let i = 0; i < reqLimit; i++) {
    collectReferencedFoldsInExpr(spec.requires[i]!, needed);
  }
  if (needed.size === 0) return needed;
  const foldByName = new Map<string, SpecFold>();
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    foldByName.set(f.name, f);
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const name of [...needed]) {
      const f = foldByName.get(name);
      if (f === undefined) continue;
      const before = needed.size;
      collectReferencedFoldsInExpr(foldCountSpecExpr(f), needed);
      collectReferencedFoldsInExpr(f.init, needed);
      collectReferencedFoldsInExpr(f.step, needed);
      if (needed.size > before) changed = true;
    }
  }
  return needed;
}
