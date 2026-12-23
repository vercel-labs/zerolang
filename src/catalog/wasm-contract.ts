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
import type { WasmProfileId, WasmTargetId } from "../wasm/types.ts";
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

export type WasmRoutineContract = {
  schema: "zerolang-wasm-contract-v1";
  id: string;
  version: string;
  target: WasmTargetId;
  isa_profile: WasmProfileId;
  verification_mode: "self_verified";
  worker_only: boolean;
  code_sha256: string;
  code_bytes: number;
  export: string;
  abi: {
    params: WasmContractParam[];
    results: WasmContractParam[];
  };
  memory: {
    shared: boolean;
    min_pages: number;
    max_pages: number;
    side_effect_class: WasmSideEffectClass;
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
    if (!p.startsWith(prefix) || !p.endsWith(".hex")) continue;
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
      "code_sha256",
      "code_bytes",
      "export",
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

  const codeSha = asString(objGet(root, "code_sha256"));
  if (codeSha === null || !SHA256_RE.test(codeSha)) {
    errors.push({ path: "code_sha256", message: "code_sha256 must be sha256:<64 lowercase hex>" });
  }
  const codeBytes = asSafeInt(objGet(root, "code_bytes"));
  if (codeBytes === null || codeBytes < 8 || codeBytes > 1_048_576) {
    errors.push({ path: "code_bytes", message: "code_bytes must be an integer in [8, 1048576]" });
  }
  const exportName = asString(objGet(root, "export"));
  if (exportName === null || !IDENT_RE.test(exportName)) {
    errors.push({ path: "export", message: "export must be a lowercase identifier" });
  }

  let params: WasmContractParam[] = [];
  let results: WasmContractParam[] = [];
  const abiObj = asObj(objGet(root, "abi"));
  if (abiObj === null) {
    errors.push({ path: "abi", message: "abi must be an object" });
  } else {
    checkAllowedKeys(abiObj, ["params", "results"], "abi", errors);
    params = parseParamList(objGet(abiObj, "params"), "abi.params", errors);
    results = parseParamList(objGet(abiObj, "results"), "abi.results", errors);
  }

  let shared = false;
  let minPages = 0;
  let maxPages = 0;
  let sideEffect: WasmSideEffectClass = "pure";
  const memObj = asObj(objGet(root, "memory"));
  if (memObj === null) {
    errors.push({ path: "memory", message: "memory must be an object" });
  } else {
    checkAllowedKeys(memObj, ["shared", "min_pages", "max_pages", "side_effect_class"], "memory", errors);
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

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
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
      abi: { params, results },
      memory: {
        shared,
        min_pages: minPages,
        max_pages: maxPages,
        side_effect_class: sideEffect,
      },
      termination: {
        kind: termKind,
        max_iterations: maxIter,
      },
    },
  };
}
