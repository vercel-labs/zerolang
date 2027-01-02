/**
 * Closed schema and fail-closed validator for WebAssembly catalog routine contracts
 * (`zerolang-wasm-contract-v1`).
 *
 * Used by `zero catalog validate` and `zero catalog verify` when a `zerolang-manifest-v2`
 * catalog bundle targets a `wasm32-*` or `wasm64-*` WebAssembly profile.
 */
import {
  isWasm64Target,
  isWasmTarget,
  validateWasmTargetAndAbi,
  wasmProfileById,
} from "../wasm/targets.ts";
import type { WasmDecodedModule } from "../wasm/decode.ts";
import { verifyPureActiveDataImmutability } from "../wasm/rodata-memory.ts";
import {
  MAX_WASM_ENTRY_BUFFERS,
  validateSubRegionsStructure,
  type WasmEntryAbiPrecondition,
  type WasmEntryBufferPrecondition,
  type WasmEntryPreconditionByExport,
  type WasmLeafFacts,
  type WasmMemorySubRegion,
} from "../wasm/verify-leaf.ts";
import {
  EMPTY_WASM_FEATURES,
  WASM_FEATURE_NAMES,
  WASM_PAGE_BYTES,
  normalizeWasmFeatures,
  type WasmFeatureName,
  type WasmFeatureSet,
  type WasmFuncType,
  type WasmMemoryType,
  type WasmProfile,
  type WasmProfileId,
  type WasmTargetId,
} from "../wasm/types.ts";
import {
  asArr,
  asBool,
  asObj,
  asSafeInt,
  asString,
  objGet,
  type JsonObject,
  type JsonValue,
} from "./json.ts";
import type { SchemaIssue, ValidationResult } from "./schema.ts";

export const WASM_CONTRACT_SCHEMA = "zerolang-wasm-contract-v1";

export type WasmContractValType = "i32" | "i64" | "f32" | "f64" | "v128";
export type WasmSideEffectClass = "pure" | "mem_write" | "stateful_arena" | "atomic_wait";
export type WasmTerminationKind = "straight_line" | "bounded_loop";

export type WasmContractParam = {
  index: number;
  name: string;
  type: WasmContractValType;
};

export type WasmContractPtrAlign = 1 | 2 | 4 | 8 | 16;

export type WasmContractEntryPreconditions = {
  ptr_param: number;
  len_param: number;
  max_len: number;
  ptr_align: WasmContractPtrAlign;
  ptr_region?: string;
};

export type WasmContractAbi = {
  params: WasmContractParam[];
  results: WasmContractParam[];
  entry_preconditions?: WasmContractEntryPreconditions | WasmContractEntryPreconditions[];
  disjoint_pairs?: [number, number][];
};

export type WasmContractExportEntry = {
  name: string;
  abi: WasmContractAbi;
};

export type WasmContractSubRegion = {
  name: string;
  base: number;
  size: number;
  access: "read" | "read_write" | "atomic_only";
};

export type WasmRoutineContract = {
  schema: "zerolang-wasm-contract-v1";
  id: string;
  version: string;
  target: WasmTargetId;
  isa_profile: WasmProfileId;
  verification_mode: "self_verified";
  worker_only: boolean;
  /** Optional opt-in WebAssembly features required by this routine (omitted when none). */
  wasm_features?: WasmFeatureName[];
  code_sha256: string;
  code_bytes: number;
  export: string;
  /** Optional multi-export list; when provided, every declared export and its ABI are checked. */
  exports?: WasmContractExportEntry[];
  abi: WasmContractAbi;
  memory: {
    shared: boolean;
    min_pages: number;
    max_pages: number;
    side_effect_class: WasmSideEffectClass;
    sub_regions?: WasmContractSubRegion[];
    attested_ro_export?: boolean;
    attested_immutable_import?: boolean;
  };
  termination: {
    kind: WasmTerminationKind;
    max_iterations: string | number | null;
  };
};

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const ROUTINE_ID_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*$/;
const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const IDENT_RE = /^[a-z][a-z0-9_]*$/;
const VALID_VAL_TYPES: readonly WasmContractValType[] = ["i32", "i64", "f32", "f64", "v128"];
const VALID_SIDE_EFFECTS: readonly WasmSideEffectClass[] = [
  "pure",
  "mem_write",
  "stateful_arena",
  "atomic_wait",
];

function checkAllowedKeys(
  obj: JsonObject,
  allowed: readonly string[],
  basePath: string,
  errors: SchemaIssue[],
): void {
  for (const key of obj.keys) {
    if (allowed.indexOf(key) < 0) {
      errors.push({ path: basePath.length > 0 ? basePath + "." + key : key, message: "unknown field" });
    }
  }
}

export function isWasmContractJson(raw: JsonValue): boolean {
  const root = asObj(raw);
  if (root === null) return false;
  return asString(objGet(root, "schema")) === WASM_CONTRACT_SCHEMA;
}

export function wasmAnatomyArchDir(target: WasmTargetId): "wasm32" | "wasm64" {
  return isWasm64Target(target) ? "wasm64" : "wasm32";
}

export function findSealedWasmCodeHex(
  sealedPaths: readonly string[],
  archDir: "wasm32" | "wasm64",
): string | null {
  const prefix = "src/" + archDir + "/";
  let found: string | null = null;
  for (let i = 0; i < sealedPaths.length; i++) {
    const p = sealedPaths[i] as string;
    const isFlat = p === "code.hex";
    const isSrc = p.startsWith(prefix) && p.endsWith(".hex");
    if (!isFlat && !isSrc) continue;
    if (found !== null) return null;
    found = p;
  }
  return found;
}

function parseParamList(
  raw: JsonValue | null,
  basePath: string,
  errors: SchemaIssue[],
): WasmContractParam[] {
  const out: WasmContractParam[] = [];
  const arr = asArr(raw);
  if (arr === null) {
    errors.push({ path: basePath, message: basePath + " must be an array" });
    return out;
  }
  const seenNames: string[] = [];
  for (let i = 0; i < arr.length; i++) {
    const itemPath = basePath + "[" + String(i) + "]";
    const obj = asObj(arr[i] ?? null);
    if (obj === null) {
      errors.push({ path: itemPath, message: "entry must be an object" });
      continue;
    }
    checkAllowedKeys(obj, ["index", "name", "type"], itemPath, errors);
    const index = asSafeInt(objGet(obj, "index"));
    if (index === null || index !== i) {
      errors.push({ path: itemPath + ".index", message: "index must equal position " + String(i) });
    }
    const name = asString(objGet(obj, "name"));
    if (name === null || !IDENT_RE.test(name)) {
      errors.push({ path: itemPath + ".name", message: "name must be a lowercase identifier" });
    } else if (seenNames.indexOf(name) >= 0) {
      errors.push({ path: itemPath + ".name", message: "duplicate name " + name });
    } else {
      seenNames.push(name);
    }
    const type = asString(objGet(obj, "type"));
    if (type === null || (VALID_VAL_TYPES as readonly string[]).indexOf(type) < 0) {
      errors.push({ path: itemPath + ".type", message: "type must be i32, i64, f32, f64, or v128" });
    }
    if (index === i && name !== null && IDENT_RE.test(name) && type !== null && (VALID_VAL_TYPES as readonly string[]).indexOf(type) >= 0) {
      out.push({ index, name, type: type as WasmContractValType });
    }
  }
  return out;
}

const MAX_WASM_CONTRACT_EXPORTS = 64;

function parseOneBufferPrecondition(
  epObj: JsonObject,
  basePath: string,
  params: readonly WasmContractParam[],
  addrType: WasmContractValType,
  minPages: number,
  upperLen: number,
  subRegionsByName: ReadonlyMap<string, WasmContractSubRegion>,
  errors: SchemaIssue[],
): WasmContractEntryPreconditions | null {
  checkAllowedKeys(epObj, ["ptr_param", "len_param", "max_len", "ptr_align", "ptr_region"], basePath, errors);
  const ptrParam = asSafeInt(objGet(epObj, "ptr_param"));
  const lenParam = asSafeInt(objGet(epObj, "len_param"));
  const maxLen = asSafeInt(objGet(epObj, "max_len"));
  const rawAlign = objGet(epObj, "ptr_align");
  const ptrAlign = rawAlign === null ? 1 : asSafeInt(rawAlign);
  const rawRegion = objGet(epObj, "ptr_region");

  if (ptrParam === null || ptrParam < 0 || ptrParam >= params.length) {
    errors.push({ path: basePath + ".ptr_param", message: "ptr_param must be a valid parameter index" });
  } else if (params[ptrParam]!.type !== addrType) {
    errors.push({
      path: basePath + ".ptr_param",
      message: `ptr_param must reference an ${addrType} parameter`,
    });
  }
  if (lenParam === null || lenParam < 0 || lenParam >= params.length) {
    errors.push({ path: basePath + ".len_param", message: "len_param must be a valid parameter index" });
  } else if (params[lenParam]!.type !== addrType) {
    errors.push({
      path: basePath + ".len_param",
      message: `len_param must reference an ${addrType} parameter`,
    });
  } else if (ptrParam !== null && lenParam === ptrParam) {
    errors.push({
      path: basePath + ".len_param",
      message: "len_param must differ from ptr_param",
    });
  }
  if (minPages < 1) {
    errors.push({
      path: basePath,
      message: "entry_preconditions requires memory.min_pages >= 1",
    });
  }
  if (maxLen === null || maxLen < 0 || maxLen > upperLen) {
    errors.push({
      path: basePath + ".max_len",
      message: `max_len must be an integer in [0, ${String(upperLen)}]`,
    });
  }
  if (ptrAlign !== 1 && ptrAlign !== 2 && ptrAlign !== 4 && ptrAlign !== 8 && ptrAlign !== 16) {
    errors.push({
      path: basePath + ".ptr_align",
      message: "ptr_align must be 1, 2, 4, 8, or 16",
    });
  }
  let ptrRegion: string | undefined = undefined;
  let regionValid = true;
  if (rawRegion !== null && rawRegion.kind !== "null") {
    const rName = asString(rawRegion);
    if (rName === null || rName.length === 0) {
      errors.push({ path: basePath + ".ptr_region", message: "ptr_region must be a non-empty string" });
      regionValid = false;
    } else {
      const targetRegion = subRegionsByName.get(rName);
      if (targetRegion === undefined) {
        errors.push({
          path: basePath + ".ptr_region",
          message: `ptr_region "${rName}" must reference a declared entry in memory.sub_regions`,
        });
        regionValid = false;
      } else if (maxLen !== null && maxLen > targetRegion.size) {
        errors.push({
          path: basePath + ".max_len",
          message: `max_len (${String(maxLen)}) cannot exceed ptr_region "${rName}" size (${String(targetRegion.size)})`,
        });
        regionValid = false;
      } else {
        ptrRegion = rName;
      }
    }
  }
  if (
    ptrParam !== null &&
    lenParam !== null &&
    ptrParam >= 0 &&
    ptrParam < params.length &&
    lenParam >= 0 &&
    lenParam < params.length &&
    ptrParam !== lenParam &&
    params[ptrParam]!.type === addrType &&
    params[lenParam]!.type === addrType &&
    minPages >= 1 &&
    maxLen !== null &&
    maxLen >= 0 &&
    maxLen <= upperLen &&
    (ptrAlign === 1 || ptrAlign === 2 || ptrAlign === 4 || ptrAlign === 8 || ptrAlign === 16) &&
    regionValid
  ) {
    const outBuf: WasmContractEntryPreconditions = {
      ptr_param: ptrParam,
      len_param: lenParam,
      max_len: maxLen,
      ptr_align: ptrAlign,
    };
    if (ptrRegion !== undefined) outBuf.ptr_region = ptrRegion;
    return outBuf;
  }
  return null;
}

function parseAbiObject(
  abiObj: JsonObject,
  basePath: string,
  validTarget: WasmTargetId,
  validProfile: WasmProfileId,
  minPages: number,
  subRegionsByName: ReadonlyMap<string, WasmContractSubRegion>,
  errors: SchemaIssue[],
): WasmContractAbi {
  checkAllowedKeys(abiObj, ["params", "results", "entry_preconditions", "disjoint_pairs"], basePath, errors);
  const params = parseParamList(objGet(abiObj, "params"), basePath + ".params", errors);
  const results = parseParamList(objGet(abiObj, "results"), basePath + ".results", errors);
  const rawEntryPreconditions = objGet(abiObj, "entry_preconditions");
  const rawDisjointPairs = objGet(abiObj, "disjoint_pairs");

  const addrType: WasmContractValType = isWasm64Target(validTarget) ? "i64" : "i32";
  const profileObj = wasmProfileById(validProfile);
  const maxProfileInput = profileObj !== null ? profileObj.maxInputBytes : 4096;
  const memMinBytes = minPages * WASM_PAGE_BYTES;
  const upperLen = maxProfileInput < memMinBytes ? maxProfileInput : memMinBytes;

  let entryPreconditions: WasmContractEntryPreconditions | WasmContractEntryPreconditions[] | undefined = undefined;
  const declaredPtrParams = new Set<number>();
  const declaredLenParams = new Set<number>();

  if (rawEntryPreconditions !== null && rawEntryPreconditions.kind !== "null") {
    const epArr = asArr(rawEntryPreconditions);
    if (epArr !== null) {
      if (epArr.length === 0) {
        errors.push({ path: basePath + ".entry_preconditions", message: "entry_preconditions array must be non-empty" });
      } else if (epArr.length > MAX_WASM_ENTRY_BUFFERS) {
        errors.push({
          path: basePath + ".entry_preconditions",
          message: `entry_preconditions exceeds cap of ${String(MAX_WASM_ENTRY_BUFFERS)} buffers`,
        });
      } else {
        const list: WasmContractEntryPreconditions[] = [];
        for (let i = 0; i < epArr.length; i++) {
          const itemPath = `${basePath}.entry_preconditions[${String(i)}]`;
          const itemObj = asObj(epArr[i] ?? null);
          if (itemObj === null) {
            errors.push({ path: itemPath, message: "buffer precondition must be an object" });
            continue;
          }
          const parsedBuf = parseOneBufferPrecondition(
            itemObj,
            itemPath,
            params,
            addrType,
            minPages,
            upperLen,
            subRegionsByName,
            errors,
          );
          if (parsedBuf !== null) {
            if (declaredPtrParams.has(parsedBuf.ptr_param)) {
              errors.push({
                path: itemPath + ".ptr_param",
                message: `duplicate ptr_param ${String(parsedBuf.ptr_param)} in entry_preconditions`,
              });
            } else {
              declaredPtrParams.add(parsedBuf.ptr_param);
              declaredLenParams.add(parsedBuf.len_param);
              list.push(parsedBuf);
            }
          }
        }
        for (const lp of declaredLenParams) {
          if (declaredPtrParams.has(lp)) {
            errors.push({
              path: basePath + ".entry_preconditions",
              message: `parameter ${String(lp)} cannot be both ptr_param and len_param`,
            });
          }
        }
        if (list.length > 0) {
          entryPreconditions = list;
        }
      }
    } else {
      const epObj = asObj(rawEntryPreconditions);
      if (epObj === null) {
        errors.push({
          path: basePath + ".entry_preconditions",
          message: "entry_preconditions must be an object, non-empty array, or null",
        });
      } else {
        const parsedBuf = parseOneBufferPrecondition(
          epObj,
          basePath + ".entry_preconditions",
          params,
          addrType,
          minPages,
          upperLen,
          subRegionsByName,
          errors,
        );
        if (parsedBuf !== null) {
          declaredPtrParams.add(parsedBuf.ptr_param);
          declaredLenParams.add(parsedBuf.len_param);
          entryPreconditions = parsedBuf;
        }
      }
    }
  }

  let disjointPairs: [number, number][] | undefined = undefined;
  if (rawDisjointPairs !== null && rawDisjointPairs.kind !== "null") {
    const dpArr = asArr(rawDisjointPairs);
    if (dpArr === null) {
      errors.push({ path: basePath + ".disjoint_pairs", message: "disjoint_pairs must be an array" });
    } else {
      const seenPairs = new Set<string>();
      const outPairs: [number, number][] = [];
      for (let i = 0; i < dpArr.length; i++) {
        const pPath = `${basePath}.disjoint_pairs[${String(i)}]`;
        const pair = asArr(dpArr[i] ?? null);
        if (pair === null || pair.length !== 2) {
          errors.push({ path: pPath, message: "each disjoint_pairs entry must be a 2-element parameter-index array" });
          continue;
        }
        const a = asSafeInt(pair[0] ?? null);
        const b = asSafeInt(pair[1] ?? null);
        if (a === null || b === null || !declaredPtrParams.has(a) || !declaredPtrParams.has(b)) {
          errors.push({
            path: pPath,
            message: "disjoint_pairs must reference declared ptr_param indices from entry_preconditions",
          });
          continue;
        }
        if (a === b) {
          errors.push({ path: pPath, message: "disjoint pair cannot reference the same ptr_param twice" });
          continue;
        }
        const key = a < b ? `${String(a)}:${String(b)}` : `${String(b)}:${String(a)}`;
        if (seenPairs.has(key)) {
          errors.push({ path: pPath, message: `duplicate disjoint pair [${String(a)}, ${String(b)}]` });
          continue;
        }
        seenPairs.add(key);
        outPairs.push([a, b]);
      }
      if (outPairs.length > 0) disjointPairs = outPairs;
    }
  }

  const abiOut: WasmContractAbi = { params, results };
  if (entryPreconditions !== undefined) abiOut.entry_preconditions = entryPreconditions;
  if (disjointPairs !== undefined) abiOut.disjoint_pairs = disjointPairs;
  return abiOut;
}

function abiSignaturesMatch(a: WasmContractAbi, b: WasmContractAbi): boolean {
  if (a.params.length !== b.params.length || a.results.length !== b.results.length) return false;
  for (let i = 0; i < a.params.length; i++) {
    if (a.params[i]!.type !== b.params[i]!.type) return false;
  }
  for (let i = 0; i < a.results.length; i++) {
    if (a.results[i]!.type !== b.results[i]!.type) return false;
  }
  return true;
}

export function validateWasmContract(raw: JsonValue): ValidationResult<WasmRoutineContract> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "contract must be a JSON object" }] };
  }

  checkAllowedKeys(
    root,
    [
      "schema",
      "id",
      "version",
      "target",
      "isa_profile",
      "verification_mode",
      "worker_only",
      "wasm_features",
      "code_sha256",
      "code_bytes",
      "export",
      "exports",
      "abi",
      "memory",
      "termination",
    ],
    "",
    errors,
  );

  const schema = asString(objGet(root, "schema"));
  if (schema !== WASM_CONTRACT_SCHEMA) {
    errors.push({ path: "schema", message: `schema must be "${WASM_CONTRACT_SCHEMA}"` });
  }
  const id = asString(objGet(root, "id"));
  if (id === null || !ROUTINE_ID_RE.test(id)) {
    errors.push({ path: "id", message: "id must match <domain>/<name> (lowercase ASCII)" });
  }
  const version = asString(objGet(root, "version"));
  if (version === null || !SEMVER_RE.test(version)) {
    errors.push({ path: "version", message: "version must be strict semver X.Y.Z" });
  }

  const targetStr = asString(objGet(root, "target"));
  const profileStr = asString(objGet(root, "isa_profile"));
  let validTarget: WasmTargetId = "wasm32-core";
  let validProfile: WasmProfileId = "zerolang-wasm32-leaf-v1";
  if (targetStr === null || !isWasmTarget(targetStr)) {
    errors.push({ path: "target", message: "target must be a supported WebAssembly target id" });
  } else {
    validTarget = targetStr;
    if (profileStr === null || profileStr.length === 0) {
      errors.push({ path: "isa_profile", message: "isa_profile must be a non-empty string" });
    } else {
      const pairing = validateWasmTargetAndAbi(targetStr, profileStr);
      if (pairing.ok === false) {
        errors.push({ path: "isa_profile", message: pairing.message });
      } else {
        validProfile = pairing.profile.id;
      }
    }
  }

  const mode = asString(objGet(root, "verification_mode"));
  if (mode !== "self_verified") {
    errors.push({ path: "verification_mode", message: 'verification_mode must be "self_verified"' });
  }

  const workerOnlyRaw = objGet(root, "worker_only");
  const workerOnly = workerOnlyRaw === null ? false : asBool(workerOnlyRaw);
  if (workerOnly === null) {
    errors.push({ path: "worker_only", message: "worker_only must be a boolean" });
  }

  const wasmFeaturesRaw = objGet(root, "wasm_features");
  let wasmFeatures: WasmFeatureName[] | undefined = undefined;
  if (wasmFeaturesRaw !== null) {
    const arr = asArr(wasmFeaturesRaw);
    if (arr === null) {
      errors.push({ path: "wasm_features", message: "wasm_features must be an array of WebAssembly feature names" });
    } else if (arr.length === 0) {
      errors.push({ path: "wasm_features", message: "wasm_features must be omitted when empty" });
    } else {
      const seen = new Set<string>();
      const list: WasmFeatureName[] = [];
      for (let i = 0; i < arr.length; i++) {
        const name = asString(arr[i]!);
        if (name === null || (WASM_FEATURE_NAMES as readonly string[]).indexOf(name) < 0) {
          errors.push({
            path: `wasm_features[${String(i)}]`,
            message: `unknown wasm_features entry (expected one of ${WASM_FEATURE_NAMES.join(", ")})`,
          });
        } else if (seen.has(name)) {
          errors.push({ path: `wasm_features[${String(i)}]`, message: `duplicate wasm_features entry "${name}"` });
        } else {
          seen.add(name);
          list.push(name as WasmFeatureName);
        }
      }
      if (list.length > 0) wasmFeatures = list;
    }
  }

  const codeSha = asString(objGet(root, "code_sha256"));
  if (codeSha === null || !SHA256_RE.test(codeSha)) {
    errors.push({ path: "code_sha256", message: "code_sha256 must be sha256:<64 lowercase hex>" });
  }
  const codeBytes = asSafeInt(objGet(root, "code_bytes"));
  if (codeBytes === null || codeBytes < 8 || codeBytes > 1_048_576) {
    errors.push({ path: "code_bytes", message: "code_bytes must be an integer in [8, 1048576]" });
  }
  const rawExport = objGet(root, "export");
  const rawExports = objGet(root, "exports");
  const hasExportsList = rawExports !== null && rawExports.kind !== "null";
  let exportName = asString(rawExport);
  if (!hasExportsList) {
    if (exportName === null || !IDENT_RE.test(exportName)) {
      errors.push({ path: "export", message: "export must be a lowercase identifier" });
    }
  } else if (rawExport !== null && rawExport.kind !== "null") {
    if (exportName === null || !IDENT_RE.test(exportName)) {
      errors.push({ path: "export", message: "export must be a lowercase identifier" });
    }
  }

  let shared = false;
  let minPages = 0;
  let maxPages = 0;
  let sideEffect: WasmSideEffectClass = "pure";
  let subRegions: WasmContractSubRegion[] | undefined = undefined;
  const subRegionsByName = new Map<string, WasmContractSubRegion>();
  let attestedRoExport = false;
  let attestedImmutableImport = false;
  const memObj = asObj(objGet(root, "memory"));
  if (memObj === null) {
    errors.push({ path: "memory", message: "memory must be an object" });
  } else {
    checkAllowedKeys(
      memObj,
      [
        "shared",
        "min_pages",
        "max_pages",
        "side_effect_class",
        "sub_regions",
        "attested_ro_export",
        "attested_immutable_import",
      ],
      "memory",
      errors,
    );
    const sharedVal = asBool(objGet(memObj, "shared"));
    if (sharedVal === null) {
      errors.push({ path: "memory.shared", message: "memory.shared must be a boolean" });
    } else {
      shared = sharedVal;
    }
    const minVal = asSafeInt(objGet(memObj, "min_pages"));
    const maxVal = asSafeInt(objGet(memObj, "max_pages"));
    const profileObj = wasmProfileById(validProfile);
    const maxAllowed = profileObj !== null ? profileObj.memory.maxPages : 256;
    if (minVal === null || minVal < 0 || minVal > maxAllowed) {
      errors.push({ path: "memory.min_pages", message: `min_pages must be in [0, ${String(maxAllowed)}]` });
    } else {
      minPages = minVal;
    }
    if (maxVal === null || maxVal < 0 || maxVal > maxAllowed) {
      errors.push({ path: "memory.max_pages", message: `max_pages must be in [0, ${String(maxAllowed)}]` });
    } else {
      maxPages = maxVal;
    }
    if (minVal !== null && maxVal !== null && minVal > maxVal) {
      errors.push({ path: "memory.min_pages", message: "min_pages cannot exceed max_pages" });
    }
    if (profileObj !== null) {
      if (shared && profileObj.memory.allowShared !== true) {
        errors.push({ path: "memory.shared", message: `profile ${profileObj.id} does not allow shared memory` });
      }
      if (!shared && profileObj.memory.requireShared === true) {
        errors.push({ path: "memory.shared", message: `profile ${profileObj.id} requires shared memory` });
      }
    }
    const se = asString(objGet(memObj, "side_effect_class"));
    if (se === null || (VALID_SIDE_EFFECTS as readonly string[]).indexOf(se) < 0) {
      errors.push({ path: "memory.side_effect_class", message: "unknown side_effect_class" });
    } else {
      sideEffect = se as WasmSideEffectClass;
      if (profileObj !== null) {
        if (sideEffect === "atomic_wait") {
          if (profileObj.threads !== true) {
            errors.push({
              path: "memory.side_effect_class",
              message: `side_effect_class "atomic_wait" requires a WebAssembly Threads profile`,
            });
          } else if (!shared) {
            errors.push({
              path: "memory.side_effect_class",
              message: `side_effect_class "atomic_wait" requires shared linear memory`,
            });
          }
        } else if (profileObj.allowedSideEffects.indexOf(sideEffect) < 0) {
          errors.push({
            path: "memory.side_effect_class",
            message: `profile ${profileObj.id} does not allow side_effect_class "${sideEffect}"`,
          });
        }
      }
    }
    const rawRoAttest = objGet(memObj, "attested_ro_export");
    if (rawRoAttest !== null) {
      const b = asBool(rawRoAttest);
      if (b === null) {
        errors.push({ path: "memory.attested_ro_export", message: "attested_ro_export must be a boolean" });
      } else {
        attestedRoExport = b;
      }
    }
    const rawImmAttest = objGet(memObj, "attested_immutable_import");
    if (rawImmAttest !== null) {
      const b = asBool(rawImmAttest);
      if (b === null) {
        errors.push({ path: "memory.attested_immutable_import", message: "attested_immutable_import must be a boolean" });
      } else {
        attestedImmutableImport = b;
      }
    }
    const rawSubRegions = objGet(memObj, "sub_regions");
    if (rawSubRegions !== null && rawSubRegions.kind !== "null") {
      const srArr = asArr(rawSubRegions);
      if (srArr === null || srArr.length === 0) {
        errors.push({ path: "memory.sub_regions", message: "sub_regions must be a non-empty array" });
      } else {
        const parsedList: WasmMemorySubRegion[] = [];
        for (let i = 0; i < srArr.length; i++) {
          const itemPath = `memory.sub_regions[${String(i)}]`;
          const itemObj = asObj(srArr[i] ?? null);
          if (itemObj === null) {
            errors.push({ path: itemPath, message: "sub_region entry must be an object" });
            continue;
          }
          checkAllowedKeys(itemObj, ["name", "base", "size", "access"], itemPath, errors);
          const rName = asString(objGet(itemObj, "name"));
          const rBase = asSafeInt(objGet(itemObj, "base"));
          const rSize = asSafeInt(objGet(itemObj, "size"));
          const rAccess = asString(objGet(itemObj, "access"));
          if (rName === null || rName.length === 0) {
            errors.push({ path: itemPath + ".name", message: "name must be a non-empty string" });
          }
          if (rBase === null || rBase < 0) {
            errors.push({ path: itemPath + ".base", message: "base must be a non-negative integer" });
          }
          if (rSize === null || rSize <= 0) {
            errors.push({ path: itemPath + ".size", message: "size must be a positive integer" });
          }
          if (rAccess !== "read" && rAccess !== "read_write" && rAccess !== "atomic_only") {
            errors.push({ path: itemPath + ".access", message: 'access must be "read", "read_write", or "atomic_only"' });
          }
          if (
            rName !== null &&
            rName.length > 0 &&
            rBase !== null &&
            rBase >= 0 &&
            rSize !== null &&
            rSize > 0 &&
            (rAccess === "read" || rAccess === "read_write" || rAccess === "atomic_only")
          ) {
            parsedList.push({ name: rName, base: rBase, size: rSize, access: rAccess });
          }
        }
        if (parsedList.length === srArr.length) {
          const structCheck = validateSubRegionsStructure(parsedList, isWasm64Target(validTarget));
          if (structCheck.ok === false) {
            errors.push({ path: "memory.sub_regions", message: structCheck.message });
          } else {
            const memMinBytes = minPages * WASM_PAGE_BYTES;
            let boundsOk = true;
            for (let i = 0; i < structCheck.regions.length; i++) {
              const r = structCheck.regions[i]!;
              if (r.size > memMinBytes || r.base > memMinBytes - r.size) {
                errors.push({
                  path: "memory.sub_regions",
                  message: `sub-region "${r.name}" [${String(r.base)}, +${String(r.size)}) exceeds memory.min_pages (${String(memMinBytes)} bytes)`,
                });
                boundsOk = false;
              }
            }
            if (boundsOk) {
              const out: WasmContractSubRegion[] = [];
              for (let i = 0; i < structCheck.regions.length; i++) {
                const r = structCheck.regions[i]!;
                const entry: WasmContractSubRegion = { name: r.name, base: r.base, size: r.size, access: r.access };
                out.push(entry);
                subRegionsByName.set(entry.name, entry);
              }
              subRegions = out;
            }
          }
        }
      }
    }
  }

  let termKind: WasmTerminationKind = "straight_line";
  let maxIter: string | number | null = null;
  const termObj = asObj(objGet(root, "termination"));
  if (termObj === null) {
    errors.push({ path: "termination", message: "termination must be an object" });
  } else {
    checkAllowedKeys(termObj, ["kind", "max_iterations"], "termination", errors);
    const tk = asString(objGet(termObj, "kind"));
    if (tk !== "straight_line" && tk !== "bounded_loop") {
      errors.push({ path: "termination.kind", message: 'kind must be "straight_line" or "bounded_loop"' });
    } else {
      termKind = tk;
    }
    const rawMax = objGet(termObj, "max_iterations");
    if (rawMax === null || rawMax.kind === "null") {
      maxIter = null;
    } else if (rawMax.kind === "num" && Number.isSafeInteger(rawMax.value) && rawMax.value >= 0) {
      maxIter = rawMax.value;
    } else if (rawMax.kind === "str" && IDENT_RE.test(rawMax.value)) {
      maxIter = rawMax.value;
    } else {
      errors.push({ path: "termination.max_iterations", message: "max_iterations must be null, a non-negative integer, or a parameter name" });
    }
  }

  let exportsList: WasmContractExportEntry[] | undefined = undefined;
  let primaryAbi: WasmContractAbi = { params: [], results: [] };
  const rawAbi = objGet(root, "abi");

  if (hasExportsList) {
    const expArr = asArr(rawExports);
    if (expArr === null || expArr.length === 0) {
      errors.push({ path: "exports", message: "exports must be a non-empty array" });
    } else if (expArr.length > MAX_WASM_CONTRACT_EXPORTS) {
      errors.push({
        path: "exports",
        message: `exports exceeds cap of ${String(MAX_WASM_CONTRACT_EXPORTS)} entries`,
      });
    } else {
      const seenExpNames = new Set<string>();
      const outExports: WasmContractExportEntry[] = [];
      for (let i = 0; i < expArr.length; i++) {
        const itemPath = `exports[${String(i)}]`;
        const itemObj = asObj(expArr[i] ?? null);
        if (itemObj === null) {
          errors.push({ path: itemPath, message: "export entry must be an object" });
          continue;
        }
        checkAllowedKeys(itemObj, ["name", "abi"], itemPath, errors);
        const eName = asString(objGet(itemObj, "name"));
        if (eName === null || !IDENT_RE.test(eName)) {
          errors.push({ path: itemPath + ".name", message: "name must be a lowercase identifier" });
        } else if (seenExpNames.has(eName)) {
          errors.push({ path: itemPath + ".name", message: `duplicate export name "${eName}"` });
        } else {
          seenExpNames.add(eName);
        }
        const eAbiObj = asObj(objGet(itemObj, "abi"));
        if (eAbiObj === null) {
          errors.push({ path: itemPath + ".abi", message: "abi must be an object" });
        } else if (eName !== null && IDENT_RE.test(eName)) {
          const parsedAbi = parseAbiObject(
            eAbiObj,
            itemPath + ".abi",
            validTarget,
            validProfile,
            minPages,
            subRegionsByName,
            errors,
          );
          outExports.push({ name: eName, abi: parsedAbi });
        }
      }
      if (outExports.length > 0) {
        exportsList = outExports;
        if (exportName === null) {
          exportName = outExports[0]!.name;
          primaryAbi = outExports[0]!.abi;
        } else {
          let foundPrimary: WasmContractExportEntry | null = null;
          for (let i = 0; i < outExports.length; i++) {
            if (outExports[i]!.name === exportName) {
              foundPrimary = outExports[i]!;
              break;
            }
          }
          if (foundPrimary === null) {
            errors.push({ path: "export", message: `export "${exportName}" must appear in exports[]` });
          } else {
            primaryAbi = foundPrimary.abi;
          }
        }
      }
    }
    if (rawAbi !== null && rawAbi.kind !== "null") {
      const abiObj = asObj(rawAbi);
      if (abiObj === null) {
        errors.push({ path: "abi", message: "abi must be an object" });
      } else {
        const parsedTopAbi = parseAbiObject(
          abiObj,
          "abi",
          validTarget,
          validProfile,
          minPages,
          subRegionsByName,
          errors,
        );
        if (exportsList !== undefined && !abiSignaturesMatch(parsedTopAbi, primaryAbi)) {
          errors.push({ path: "abi", message: `top-level abi disagrees with primary export "${exportName ?? ""}" in exports[]` });
        }
      }
    }
  } else {
    const abiObj = asObj(rawAbi);
    if (abiObj === null) {
      errors.push({ path: "abi", message: "abi must be an object" });
    } else {
      primaryAbi = parseAbiObject(
        abiObj,
        "abi",
        validTarget,
        validProfile,
        minPages,
        subRegionsByName,
        errors,
      );
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const memOut: WasmRoutineContract["memory"] = {
    shared,
    min_pages: minPages,
    max_pages: maxPages,
    side_effect_class: sideEffect,
  };
  if (subRegions !== undefined) memOut.sub_regions = subRegions;
  if (attestedRoExport) memOut.attested_ro_export = true;
  if (attestedImmutableImport) memOut.attested_immutable_import = true;

  const contractOut: WasmRoutineContract = {
    schema: WASM_CONTRACT_SCHEMA,
    id: id as string,
    version: version as string,
    target: validTarget,
    isa_profile: validProfile,
    verification_mode: "self_verified",
    worker_only: workerOnly === true,
    code_sha256: codeSha as string,
    code_bytes: codeBytes as number,
    export: exportName as string,
    abi: primaryAbi,
    memory: memOut,
    termination: {
      kind: termKind,
      max_iterations: maxIter,
    },
  };
  if (wasmFeatures !== undefined) contractOut.wasm_features = wasmFeatures;
  if (exportsList !== undefined) contractOut.exports = exportsList;

  return { ok: true, value: contractOut };
}

/**
 * Derive explicit entry pointer/length preconditions solely from what the sealed
 * `zerolang-wasm-contract-v1` contract declares. Contracts that declare no
 * `abi.entry_preconditions` receive `{ kind: "none" }` so every entry parameter starts
 * unrestricted and memory accesses must prove their own bounds.
 */
/** Convert a contract's optional `wasm_features` list into a canonical `WasmFeatureSet`. */
export function contractWasmFeatures(contract: WasmRoutineContract): WasmFeatureSet {
  const list = contract.wasm_features;
  if (list === undefined || list.length === 0) return EMPTY_WASM_FEATURES;
  return normalizeWasmFeatures({
    tailCall: list.indexOf("tail-call") >= 0,
    relaxedSimd: list.indexOf("relaxed-simd") >= 0,
    wideArithmetic: list.indexOf("wide-arithmetic") >= 0,
  });
}

function derivePreconditionFromAbi(abi: WasmContractAbi): WasmEntryAbiPrecondition {
  const ep = abi.entry_preconditions;
  if (ep === undefined) {
    return { kind: "none" };
  }
  const hasDisjoint = abi.disjoint_pairs !== undefined && abi.disjoint_pairs.length > 0;
  if (!Array.isArray(ep) && !hasDisjoint) {
    const single: WasmEntryAbiPrecondition = {
      kind: "ptr_len",
      ptrParam: ep.ptr_param,
      lenParam: ep.len_param,
      maxLen: ep.max_len,
      ptrAlign: ep.ptr_align,
    };
    if (ep.ptr_region !== undefined) single.ptrRegion = ep.ptr_region;
    return single;
  }
  const list = Array.isArray(ep) ? ep : [ep];
  const buffers: WasmEntryBufferPrecondition[] = [];
  for (let i = 0; i < list.length; i++) {
    const item = list[i]!;
    const b: WasmEntryBufferPrecondition = {
      ptrParam: item.ptr_param,
      lenParam: item.len_param,
      maxLen: item.max_len,
      ptrAlign: item.ptr_align,
    };
    if (item.ptr_region !== undefined) b.ptrRegion = item.ptr_region;
    buffers.push(b);
  }
  const multi: WasmEntryAbiPrecondition = {
    kind: "multi_ptr_len",
    buffers,
  };
  if (hasDisjoint) multi.disjointPairs = abi.disjoint_pairs;
  return multi;
}

export function deriveWasmEntryPrecondition(contract: WasmRoutineContract): WasmEntryAbiPrecondition {
  return derivePreconditionFromAbi(contract.abi);
}

export function deriveWasmEntryPreconditionsByExport(
  contract: WasmRoutineContract,
): WasmEntryPreconditionByExport[] | null {
  if (contract.exports === undefined || contract.exports.length === 0) {
    return null;
  }
  const out: WasmEntryPreconditionByExport[] = [];
  for (let i = 0; i < contract.exports.length; i++) {
    const exp = contract.exports[i]!;
    out.push({
      exportName: exp.name,
      precondition: derivePreconditionFromAbi(exp.abi),
    });
  }
  return out;
}

function stripHostFunctionImports(profile: WasmProfile): WasmProfile {
  const importsPolicy: WasmProfile["imports"] = {
    kind: profile.imports.kind === "browser-none" ? "browser-none" : "none",
    allowWasi: false,
    allowedModules: [],
  };
  if (profile.imports.allowUnsharedMemoryImport === true) {
    importsPolicy.allowUnsharedMemoryImport = true;
  }
  if (profile.imports.allowSharedMemoryImport === true) {
    importsPolicy.allowSharedMemoryImport = true;
  }
  return {
    ...profile,
    imports: importsPolicy,
  };
}

/**
 * Derive the effective verification profile as the intersection of the target profile's
 * permissions and the contract's own declared `memory.side_effect_class`.
 *
 * Security Review Finding 2: Every memory-only side-effect class (`pure`, `mem_write`,
 * `stateful_arena`, `atomic_wait`) strips WASI/host function imports (`allowWasi: false`,
 * `allowedModules: []`) and excludes `"wasi:preview1"` from `allowedSideEffects`, so
 * external host I/O cannot slip through a memory-only contract.
 */
export function intersectWasmProfileWithContract(
  profile: WasmProfile,
  contract: WasmRoutineContract,
): { ok: true; profile: WasmProfile } | { ok: false; message: string } {
  const se = contract.memory.side_effect_class;
  const noHostImports = stripHostFunctionImports(profile);
  if (se === "pure") {
    if (profile.allowedSideEffects.indexOf("pure") < 0) {
      return { ok: false, message: `profile ${profile.id} does not allow side_effect_class "pure"` };
    }
    return { ok: true, profile: { ...noHostImports, allowedSideEffects: ["pure"] } };
  }
  if (se === "mem_write" || se === "stateful_arena") {
    if (profile.allowedSideEffects.indexOf(se) < 0) {
      return { ok: false, message: `profile ${profile.id} does not allow side_effect_class "${se}"` };
    }
    const allowed: string[] = [];
    if (profile.allowedSideEffects.indexOf("pure") >= 0) allowed.push("pure");
    allowed.push(se);
    return { ok: true, profile: { ...noHostImports, allowedSideEffects: allowed } };
  }
  // atomic_wait
  if (profile.threads !== true) {
    return { ok: false, message: `side_effect_class "atomic_wait" requires a WebAssembly Threads profile` };
  }
  if (!contract.memory.shared) {
    return { ok: false, message: `side_effect_class "atomic_wait" requires shared linear memory` };
  }
  const allowed: string[] = [];
  for (let i = 0; i < profile.allowedSideEffects.length; i++) {
    const item = profile.allowedSideEffects[i] as string;
    if (item !== "wasi:preview1") allowed.push(item);
  }
  return { ok: true, profile: { ...noHostImports, allowedSideEffects: allowed } };
}

type DefinedExportResolution =
  | { ok: true; funcIndex: number; localIndex: number; funcType: WasmFuncType }
  | { ok: false; message: string };

function countImportedFuncs(mod: WasmDecodedModule): number {
  let count = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (mod.imports[i]!.desc.kind === "func") count += 1;
  }
  return count;
}

function resolveDefinedExportFunc(mod: WasmDecodedModule, exportName: string): DefinedExportResolution {
  const importedFuncs = countImportedFuncs(mod);
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind !== "func" || exp.name !== exportName) continue;
    if (exp.index < importedFuncs) {
      return {
        ok: false,
        message: `contract export "${exportName}" resolves to imported function ${String(exp.index)}, but catalog routines must export a locally defined function`,
      };
    }
    const localIdx = exp.index - importedFuncs;
    if (localIdx < 0 || localIdx >= mod.functions.length || localIdx >= mod.codes.length) {
      return {
        ok: false,
        message: `contract export "${exportName}" function index ${String(exp.index)} has no defined body`,
      };
    }
    const typeIdx = mod.functions[localIdx];
    const funcType = typeIdx !== undefined ? (mod.types[typeIdx] ?? null) : null;
    if (funcType === null) {
      return {
        ok: false,
        message: `contract export "${exportName}" has unknown type index ${String(typeIdx ?? -1)}`,
      };
    }
    return { ok: true, funcIndex: exp.index, localIndex: localIdx, funcType };
  }
  return { ok: false, message: `contract export "${exportName}" is not an exported function in the module` };
}

function resolveMemory0(mod: WasmDecodedModule): WasmMemoryType | null {
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "memory") return imp.desc.memoryType;
  }
  return mod.memories.length > 0 ? (mod.memories[0] ?? null) : null;
}

function isPureForbiddenOp(opcode: number, subOpcode: number | null): string | null {
  if (opcode >= 0x36 && opcode <= 0x3e) return "memory store";
  if (opcode === 0x40) return "memory.grow";
  if (opcode === 0x24) return "global.set";
  if (opcode === 0x26) return "table.set";
  if (opcode === 0xfc) {
    if (subOpcode === 0x08) return "memory.init";
    if (subOpcode === 0x0a) return "memory.copy";
    if (subOpcode === 0x0b) return "memory.fill";
    if (subOpcode === 0x0c) return "table.init";
    if (subOpcode === 0x0e) return "table.copy";
    if (subOpcode === 0x0f) return "table.grow";
    if (subOpcode === 0x11) return "table.fill";
  }
  if (opcode === 0xfd) {
    if (subOpcode === 0x0b || (subOpcode !== null && subOpcode >= 0x58 && subOpcode <= 0x5b)) {
      return "SIMD memory store";
    }
  }
  if (opcode === 0xfe) {
    if (subOpcode === 0x00) return "memory.atomic.notify";
    if (subOpcode === 0x01) return "memory.atomic.wait32";
    if (subOpcode === 0x02) return "memory.atomic.wait64";
    if (subOpcode !== null && subOpcode >= 0x17 && subOpcode <= 0x4e) {
      return "atomic memory store/RMW";
    }
  }
  return null;
}

/**
 * Verify that a decoded WebAssembly module conforms to every claim in its sealed
 * `zerolang-wasm-contract-v1` contract: exported function ABI signature, memory 0 limits
 * and sharedness, side-effect class across all functions, and termination kind.
 */
export function checkWasmModuleMatchesContract(
  mod: WasmDecodedModule,
  contract: WasmRoutineContract,
  facts: WasmLeafFacts | null,
): { ok: true } | { ok: false; message: string } {
  // 1. Every declared exported function must be locally defined (never a re-exported import) and match its declared ABI
  const exportSpecs: readonly WasmContractExportEntry[] =
    contract.exports !== undefined && contract.exports.length > 0
      ? contract.exports
      : [{ name: contract.export, abi: contract.abi }];
  for (let ei = 0; ei < exportSpecs.length; ei++) {
    const spec = exportSpecs[ei]!;
    const definedExp = resolveDefinedExportFunc(mod, spec.name);
    if (definedExp.ok === false) {
      return { ok: false, message: definedExp.message };
    }
    const funcType = definedExp.funcType;
    if (funcType.params.length !== spec.abi.params.length) {
      return {
        ok: false,
        message: `export "${spec.name}" takes ${String(funcType.params.length)} param(s), contract declares ${String(spec.abi.params.length)}`,
      };
    }
    for (let i = 0; i < spec.abi.params.length; i++) {
      const want = spec.abi.params[i]!.type;
      const got = funcType.params[i];
      if (got !== want) {
        return {
          ok: false,
          message: `export "${spec.name}" param ${String(i)} (${spec.abi.params[i]!.name}) has type ${String(got)}, contract declares ${want}`,
        };
      }
    }
    if (funcType.results.length !== spec.abi.results.length) {
      return {
        ok: false,
        message: `export "${spec.name}" returns ${String(funcType.results.length)} result(s), contract declares ${String(spec.abi.results.length)}`,
      };
    }
    for (let i = 0; i < spec.abi.results.length; i++) {
      const want = spec.abi.results[i]!.type;
      const got = funcType.results[i];
      if (got !== want) {
        return {
          ok: false,
          message: `export "${spec.name}" result ${String(i)} (${spec.abi.results[i]!.name}) has type ${String(got)}, contract declares ${want}`,
        };
      }
    }
  }

  // 2. Memory 0 limits and sharedness match
  const mem0 = resolveMemory0(mod);
  if (contract.memory.min_pages === 0 && contract.memory.max_pages === 0) {
    if (mem0 !== null) {
      const actualShared = mem0.limits.shared === true;
      if (actualShared !== contract.memory.shared || mem0.limits.min !== 0 || mem0.limits.max !== 0) {
        return {
          ok: false,
          message: `module memory 0 (shared=${String(actualShared)}, min=${String(mem0.limits.min)}, max=${String(mem0.limits.max)}) disagrees with contract`,
        };
      }
    }
  } else {
    if (mem0 === null) {
      return { ok: false, message: "contract declares linear memory 0, but module defines or imports no memory" };
    }
    const actualShared = mem0.limits.shared === true;
    if (actualShared !== contract.memory.shared) {
      return {
        ok: false,
        message: `module memory 0 shared=${String(actualShared)} disagrees with contract memory.shared=${String(contract.memory.shared)}`,
      };
    }
    if (mem0.limits.min !== contract.memory.min_pages) {
      return {
        ok: false,
        message: `module memory 0 min_pages=${String(mem0.limits.min)} disagrees with contract memory.min_pages=${String(contract.memory.min_pages)}`,
      };
    }
    if (mem0.limits.max !== contract.memory.max_pages) {
      return {
        ok: false,
        message: `module memory 0 max_pages=${String(mem0.limits.max)} disagrees with contract memory.max_pages=${String(contract.memory.max_pages)}`,
      };
    }
  }

  // 3. Enforce contract memory.side_effect_class across every instruction, import, and data segment
  const se = contract.memory.side_effect_class;
  const importedFuncs = countImportedFuncs(mod);
  // Security Review Finding 2: every memory-only side_effect_class forbids host/WASI function
  // imports and any direct or tail call to an imported function.
  if (importedFuncs > 0) {
    return {
      ok: false,
      message: `side_effect_class "${se}" forbids imported functions (${String(importedFuncs)} host/WASI function import(s) found)`,
    };
  }
  for (let c = 0; c < mod.codes.length; c++) {
    const insns = mod.codes[c]!.insns;
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i]!;
      if ((insn.opcode === 0x10 || insn.opcode === 0x12) && insn.imm.kind === "u32" && insn.imm.value < importedFuncs) {
        return {
          ok: false,
          message: `side_effect_class "${se}" forbids calling imported function ${String(insn.imm.value)}`,
        };
      }
    }
  }
  if (se === "pure") {
    const activeDataCheck = verifyPureActiveDataImmutability(mod, {
      attestedReadOnlyExport: contract.memory.attested_ro_export === true,
      attestedImmutableImport: contract.memory.attested_immutable_import === true,
    });
    if (activeDataCheck.ok === false) {
      return { ok: false, message: activeDataCheck.message };
    }
    if (facts !== null && facts.writesMemory) {
      return { ok: false, message: `side_effect_class "pure" forbids writing linear memory` };
    }
    for (let c = 0; c < mod.codes.length; c++) {
      const insns = mod.codes[c]!.insns;
      for (let i = 0; i < insns.length; i++) {
        const insn = insns[i]!;
        const bad = isPureForbiddenOp(insn.opcode, insn.subOpcode);
        if (bad !== null) {
          return {
            ok: false,
            message: `side_effect_class "pure" forbids ${bad} (${insn.mnemonic}) in function ${String(mod.codes[c]!.funcIndex)}`,
          };
        }
      }
    }
  } else if (se === "mem_write" || se === "stateful_arena") {
    for (let c = 0; c < mod.codes.length; c++) {
      const insns = mod.codes[c]!.insns;
      for (let i = 0; i < insns.length; i++) {
        const insn = insns[i]!;
        if (insn.opcode === 0xfe && (insn.subOpcode === 0x00 || insn.subOpcode === 0x01 || insn.subOpcode === 0x02)) {
          return {
            ok: false,
            message: `side_effect_class "${se}" forbids ${insn.mnemonic} (declare "atomic_wait")`,
          };
        }
      }
    }
  }

  // 4. Termination kind consistency
  if (contract.termination.kind === "straight_line" && facts !== null && facts.loops > 0) {
    return {
      ok: false,
      message: `contract declares termination.kind "straight_line", but module contains ${String(facts.loops)} loop(s)`,
    };
  }

  return { ok: true };
}
