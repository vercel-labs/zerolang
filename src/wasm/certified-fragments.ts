/**
 * Whitelisted WebAssembly certified fragment classifiers (`wasm32-scalar-leaf-v1`,
 * `wasm64-scalar-leaf-v1`) and catalog executable-byte coverage reporter (`P2.1`, `FB2-03`).
 *
 * Security & honesty invariants:
 * - Decodes AND type-validates the WebAssembly module with `decodeWasmModule` +
 *   `validateDecodedWasmModule` before inspecting any function body.
 * - Refuses imports, `start` functions, tables, globals, element/data segments,
 *   calls (`call` / `call_indirect`), memory loads/stores/`memory.*`, floating-point
 *   instructions (`f32.*`/`f64.*`), SIMD (`v128`/`i8x16`/...), and `unreachable`/`br_table`
 *   fail-closed (`status: "unsupported"`).
 * - Separates `wasm32-scalar-leaf-v1` (zero `memory64` declarations) from
 *   `wasm64-scalar-leaf-v1` (explicit `memory64` target compatibility).
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { asObj, asString, objGet, parseJson } from "../catalog/json.ts";
import { parseHexWithMap } from "../verify/source-map.ts";
import { decodeWasmModule } from "./decode.ts";
import { validateDecodedWasmModule } from "./validate.ts";

export const WASM32_SCALAR_LEAF_V1_ID = "wasm32-scalar-leaf-v1";
export const WASM64_SCALAR_LEAF_V1_ID = "wasm64-scalar-leaf-v1";

export type WasmFragmentArch = "wasm32" | "wasm64";

export type WasmCertifiedFragmentSpec = {
  readonly id: string;
  readonly arch: WasmFragmentArch;
  readonly machineModel: string;
  readonly propertyAxes: readonly string[];
  readonly specGrammar: string;
  readonly allowedMnemonics: readonly string[];
  readonly allowsMemoryAccess: boolean;
  readonly allowsCalls: boolean;
  readonly allowsImports: boolean;
  readonly theoryDigest: string;
};

const WASM_SCALAR_LEAF_ALLOWED_MNEMONICS: readonly string[] = [
  "nop",
  "block",
  "loop",
  "if",
  "else",
  "end",
  "br",
  "br_if",
  "return",
  "drop",
  "select",
  "local.get",
  "local.set",
  "local.tee",
  "i32.const",
  "i64.const",
  "i32.eqz",
  "i32.eq",
  "i32.ne",
  "i32.lt_s",
  "i32.lt_u",
  "i32.gt_s",
  "i32.gt_u",
  "i32.le_s",
  "i32.le_u",
  "i32.ge_s",
  "i32.ge_u",
  "i64.eqz",
  "i64.eq",
  "i64.ne",
  "i64.lt_s",
  "i64.lt_u",
  "i64.gt_s",
  "i64.gt_u",
  "i64.le_s",
  "i64.le_u",
  "i64.ge_s",
  "i64.ge_u",
  "i32.clz",
  "i32.ctz",
  "i32.popcnt",
  "i32.add",
  "i32.sub",
  "i32.mul",
  "i32.div_s",
  "i32.div_u",
  "i32.rem_s",
  "i32.rem_u",
  "i32.and",
  "i32.or",
  "i32.xor",
  "i32.shl",
  "i32.shr_s",
  "i32.shr_u",
  "i32.rotl",
  "i32.rotr",
  "i64.clz",
  "i64.ctz",
  "i64.popcnt",
  "i64.add",
  "i64.sub",
  "i64.mul",
  "i64.div_s",
  "i64.div_u",
  "i64.rem_s",
  "i64.rem_u",
  "i64.and",
  "i64.or",
  "i64.xor",
  "i64.shl",
  "i64.shr_s",
  "i64.shr_u",
  "i64.rotl",
  "i64.rotr",
  "i32.wrap_i64",
  "i64.extend_i32_s",
  "i64.extend_i32_u",
  "i32.extend8_s",
  "i32.extend16_s",
  "i64.extend8_s",
  "i64.extend16_s",
  "i64.extend32_s",
];

const ALLOWED_MNEMONIC_SET: ReadonlySet<string> = new Set(WASM_SCALAR_LEAF_ALLOWED_MNEMONICS);

function computeWasmFragmentTheoryDigest(id: string, arch: WasmFragmentArch): string {
  const payload = JSON.stringify({
    id,
    arch,
    machineModel: `${arch}-stack-locals-scalar-v1`,
    propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
    specGrammar: "zerolang-spec-scalar-bv-v1",
    allowedMnemonics: WASM_SCALAR_LEAF_ALLOWED_MNEMONICS,
    allowsMemoryAccess: false,
    allowsCalls: false,
    allowsImports: false,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

export const WASM32_SCALAR_LEAF_V1_FRAGMENT: WasmCertifiedFragmentSpec = {
  id: WASM32_SCALAR_LEAF_V1_ID,
  arch: "wasm32",
  machineModel: "wasm32-stack-locals-scalar-v1",
  propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
  specGrammar: "zerolang-spec-scalar-bv-v1",
  allowedMnemonics: WASM_SCALAR_LEAF_ALLOWED_MNEMONICS,
  allowsMemoryAccess: false,
  allowsCalls: false,
  allowsImports: false,
  theoryDigest: computeWasmFragmentTheoryDigest(WASM32_SCALAR_LEAF_V1_ID, "wasm32"),
};

export const WASM64_SCALAR_LEAF_V1_FRAGMENT: WasmCertifiedFragmentSpec = {
  id: WASM64_SCALAR_LEAF_V1_ID,
  arch: "wasm64",
  machineModel: "wasm64-stack-locals-scalar-v1",
  propertyAxes: ["cf", "spatial", "temporal", "syscalls", "functional", "ct_timing"],
  specGrammar: "zerolang-spec-scalar-bv-v1",
  allowedMnemonics: WASM_SCALAR_LEAF_ALLOWED_MNEMONICS,
  allowsMemoryAccess: false,
  allowsCalls: false,
  allowsImports: false,
  theoryDigest: computeWasmFragmentTheoryDigest(WASM64_SCALAR_LEAF_V1_ID, "wasm64"),
};

export type WasmFragmentClassificationResult =
  | {
      readonly admitted: true;
      readonly fragmentId: string;
      readonly theoryDigest: string;
      readonly functionCount: number;
      readonly insnCount: number;
      readonly execBytes: number;
    }
  | {
      readonly admitted: false;
      readonly status: "unsupported";
      readonly code: string;
      readonly offset: number;
      readonly reason: string;
    };

/**
 * Classifies a WebAssembly module byte sequence against `wasm32-scalar-leaf-v1`
 * or `wasm64-scalar-leaf-v1`. Fails closed (`status: "unsupported"`) on empty input,
 * decode/validation failure, imports, start function, tables, globals, data/element
 * segments, non-integer value types, memory/SIMD/FP/call/trap instructions, or memory64 mismatch.
 */
export function classifyWasmScalarLeafFragment(
  bytes: readonly number[],
  arch: WasmFragmentArch = "wasm32",
): WasmFragmentClassificationResult {
  const spec = arch === "wasm64" ? WASM64_SCALAR_LEAF_V1_FRAGMENT : WASM32_SCALAR_LEAF_V1_FRAGMENT;
  if (bytes.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-empty-input",
      offset: 0,
      reason: `empty byte stream cannot be admitted to ${spec.id}`,
    };
  }
  const decoded = decodeWasmModule(bytes, { memory64: arch === "wasm64" });
  if (!decoded.ok) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-decode-failed",
      offset: decoded.offset,
      reason: `${decoded.code}: ${decoded.message}`,
    };
  }
  const mod = decoded.module;
  const val = validateDecodedWasmModule(mod, { memory64: arch === "wasm64" });
  if (!val.ok) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-wasm-invalid",
      offset: val.offset ?? 0,
      reason: `${val.code}: ${val.message}`,
    };
  }
  if (mod.imports.length > 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-imports-unsupported",
      offset: 0,
      reason: `module has ${String(mod.imports.length)} import(s) (outside ${spec.id})`,
    };
  }
  if (mod.start !== null) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-start-unsupported",
      offset: 0,
      reason: `module declares a start function (outside ${spec.id})`,
    };
  }
  if (mod.tables.length > 0 || mod.globals.length > 0 || mod.elements.length > 0 || mod.data.length > 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-stateful-sections-unsupported",
      offset: 0,
      reason: `tables, globals, element segments, and data segments are outside ${spec.id}`,
    };
  }
  if (arch === "wasm32" && mod.memories.some((m) => m.limits.memory64 === true)) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-memory64-mismatch",
      offset: 0,
      reason: `memory64 module cannot be admitted to ${WASM32_SCALAR_LEAF_V1_ID}`,
    };
  }
  if (mod.codes.length === 0) {
    return {
      admitted: false,
      status: "unsupported",
      code: "fragment-no-functions",
      offset: 0,
      reason: `module defines zero functions`,
    };
  }

  // Enforce pure i32/i64 function signatures and locals (no f32/f64/v128/ref types).
  for (let ti = 0; ti < mod.types.length; ti++) {
    const ty = mod.types[ti]!;
    for (let pi = 0; pi < ty.params.length; pi++) {
      const vt = ty.params[pi]!;
      if (vt !== "i32" && vt !== "i64") {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-non-integer-type",
          offset: 0,
          reason: `parameter type '${vt}' is outside ${spec.id}`,
        };
      }
    }
    for (let ri = 0; ri < ty.results.length; ri++) {
      const vt = ty.results[ri]!;
      if (vt !== "i32" && vt !== "i64") {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-non-integer-type",
          offset: 0,
          reason: `result type '${vt}' is outside ${spec.id}`,
        };
      }
    }
  }

  let totalInsns = 0;
  for (let fi = 0; fi < mod.codes.length; fi++) {
    const body = mod.codes[fi]!;
    for (let li = 0; li < body.locals.length; li++) {
      const l = body.locals[li]!;
      if (l.valType !== "i32" && l.valType !== "i64") {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-non-integer-type",
          offset: body.bodyOffset,
          reason: `local type '${l.valType}' is outside ${spec.id}`,
        };
      }
    }
    for (let ii = 0; ii < body.insns.length; ii++) {
      const insn = body.insns[ii]!;
      if (insn.simd || !ALLOWED_MNEMONIC_SET.has(insn.mnemonic)) {
        return {
          admitted: false,
          status: "unsupported",
          code: "fragment-disallowed-opcode",
          offset: insn.offset,
          reason: `opcode '${insn.mnemonic}' is outside ${spec.id}`,
        };
      }
      totalInsns += 1;
    }
  }

  return {
    admitted: true,
    fragmentId: spec.id,
    theoryDigest: spec.theoryDigest,
    functionCount: mod.codes.length,
    insnCount: totalInsns,
    execBytes: bytes.length,
  };
}

export type WasmCatalogFragmentCoverageReport = {
  readonly fragmentId: string;
  readonly arch: WasmFragmentArch;
  readonly theoryDigest: string;
  readonly totalBundles: number;
  readonly admittedBundles: number;
  readonly totalExecBytes: number;
  readonly admittedExecBytes: number;
  readonly admittedBytePct: number;
  readonly admittedBundleIds: readonly string[];
};

function findWasmHex(bundleDir: string, arch: WasmFragmentArch): string | null {
  const srcDir = join(bundleDir, "src", arch);
  if (existsSync(srcDir)) {
    const entries = readdirSync(srcDir).filter((f) => f.endsWith(".hex")).sort();
    if (entries.length > 0) return join(srcDir, entries[0]!);
  }
  const direct = join(bundleDir, arch, "code.hex");
  if (existsSync(direct)) return direct;
  return null;
}

function readV3WasmCodeMeta(
  bundleRoot: string,
  arch: WasmFragmentArch,
): { readonly hexPath: string; readonly bundleId: string } | null {
  const mp = join(bundleRoot, "manifest.json");
  if (!existsSync(mp)) return null;
  const parsed = parseJson(readFileSync(mp, "utf8"));
  if (!parsed.ok) return null;
  const root = asObj(parsed.value);
  if (root === null || asString(objGet(root, "schema")) !== "zerolang-manifest-v3") return null;
  const version = asString(objGet(root, "version")) ?? "0.0.0";
  const arches = asObj(objGet(root, "arches"));
  const archEntry = arches !== null ? asObj(objGet(arches, arch)) : null;
  if (archEntry === null) return null;
  const hexPath = join(bundleRoot, arch, "code.hex");
  if (!existsSync(hexPath)) return null;
  const id = asString(objGet(archEntry, "id")) ?? arch;
  return { hexPath, bundleId: `${id}@${version}` };
}

/**
 * Measures exact executable-byte coverage of `wasm32-scalar-leaf-v1` or
 * `wasm64-scalar-leaf-v1` across all matching bundles under `catalogRoot`.
 */
export function measureWasmCatalogFragmentCoverage(
  catalogRoot: string,
  arch: WasmFragmentArch = "wasm32",
): WasmCatalogFragmentCoverageReport {
  const spec = arch === "wasm64" ? WASM64_SCALAR_LEAF_V1_FRAGMENT : WASM32_SCALAR_LEAF_V1_FRAGMENT;
  let totalBundles = 0;
  let admittedBundles = 0;
  let totalExecBytes = 0;
  let admittedExecBytes = 0;
  const admittedBundleIds: string[] = [];

  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir).sort()) {
      const full = join(dir, ent);
      const st = statSync(full);
      if (!st.isDirectory()) continue;
      const v3Meta = readV3WasmCodeMeta(full, arch);
      if (v3Meta !== null) {
        const parsed = parseHexWithMap(readFileSync(v3Meta.hexPath, "utf8"), v3Meta.hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${v3Meta.hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classifyWasmScalarLeafFragment(bytes, arch);
        if (cls.admitted) {
          admittedBundles += 1;
          admittedExecBytes += bytes.length;
          admittedBundleIds.push(v3Meta.bundleId);
        }
        continue;
      }
      if (existsSync(join(full, "manifest.json")) && !existsSync(join(full, "contract.json"))) {
        continue;
      }
      const contractPath = join(full, "contract.json");
      if (existsSync(contractPath)) {
        const hexPath = findWasmHex(full, arch);
        if (hexPath === null) continue;
        const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
        if (!parsed.ok) {
          throw new Error(`failed to parse catalog hex '${hexPath}': ${parsed.error.message}`);
        }
        const bytes = parsed.map.bytes;
        totalBundles += 1;
        totalExecBytes += bytes.length;
        const cls = classifyWasmScalarLeafFragment(bytes, arch);
        if (cls.admitted) {
          admittedBundles += 1;
          admittedExecBytes += bytes.length;
          const c = JSON.parse(readFileSync(contractPath, "utf8")) as { id?: string; version?: string };
          admittedBundleIds.push(`${c.id ?? ent}@${c.version ?? "0.0.0"}`);
        }
      } else {
        walk(full);
      }
    }
  };
  walk(catalogRoot);
  admittedBundleIds.sort();

  const admittedBytePct =
    totalExecBytes > 0 ? Math.round((admittedExecBytes / totalExecBytes) * 10000) / 100 : 0;

  return {
    fragmentId: spec.id,
    arch,
    theoryDigest: spec.theoryDigest,
    totalBundles,
    admittedBundles,
    totalExecBytes,
    admittedExecBytes,
    admittedBytePct,
    admittedBundleIds,
  };
}
