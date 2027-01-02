/**
 * Authenticated `wasm-mod-v1` verification cache helper for `verifyWasmModuleLeaf`.
 *
 * Security & soundness invariants:
 * - Hard bypass whenever `waiverChecker !== null` (records bypass, zero cache reads/writes).
 * - Never stores entries when `result.ok === false` or `result.waived.length > 0`.
 * - Excludes `wasm32-threads` (`profile.threads === true`), `wasm64` (`addressType === "i64"`),
 *   `checkRaceFreedom`, `ownership`, and operator `hostImports` fail-closed.
 * - Length-prefixed canonical key over all non-function `WasmModuleVerifyOptions` fields
 *   (full effective `WasmProfile` digest, `module_sha256`, typed `funcSelector`,
 *   `memorySubRegions`, tri-state `assumeLeafAbi`, `entryAbiPrecondition`, `entryExportName`,
 *   `ptrAlign`, `workerOnly`, `skipOracle`, `allowBoundedMemoryGrow`, and `features`).
 * - Stores and strictly parses the full reconstructible `WasmLeafVerifyResult` (`leaf.funcIndex`,
 *   all 12 `WasmLeafFacts` fields, `oracle`, and `message`) with zero `any`.
 */
import { createHash } from "node:crypto";

import { asObj, asSafeInt, asString, objGet, parseJson, type JsonValue } from "../catalog/json.ts";
import { computeVerifyCacheKey, type VerifyCacheCapability } from "../verify/cache.ts";
import { wasmFeatureList, type WasmFeatureSet, type WasmProfile } from "./types.ts";
import type {
  WasmEntryAbiPrecondition,
  WasmEntryPreconditionByExport,
  WasmLeafFacts,
  WasmLeafVerifyResult,
  WasmMemorySubRegion,
  WasmModuleVerifyOptions,
} from "./verify-leaf.ts";

export type CachedWasmModulePayload = {
  readonly message: string;
  readonly funcIndex: number | null;
  readonly facts: WasmLeafFacts;
  readonly oracleUsed: boolean;
  readonly oracleName: string | null;
  readonly oracleChecked: number;
};

function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Lossless UTF-16 code-unit hex encoding so embedded separators AND ill-formed Unicode
 * (such as lone surrogates `"\uD800"` vs replacement char `"\uFFFD"`) can never collide
 * when hashed as UTF-8.
 */
function encodeStr(s: string): string {
  const units: string[] = [];
  for (let i = 0; i < s.length; i++) {
    units.push(s.charCodeAt(i).toString(16).padStart(4, "0"));
  }
  return String(s.length) + ":" + units.join("");
}

function encodeStrList(items: readonly string[]): string {
  const parts: string[] = [];
  for (let i = 0; i < items.length; i++) {
    parts.push(encodeStr(items[i] as string));
  }
  return String(items.length) + "[" + parts.join(",") + "]";
}

/** Canonical SHA-256 digest of every effective field of `WasmProfile`. */
export function computeWasmProfileDigest(profile: WasmProfile): string {
  const parts: string[] = [
    "id=" + encodeStr(profile.id),
    "target=" + encodeStr(profile.target),
    "abi=" + encodeStr(profile.abi),
    "maxSlotBytes=" + String(profile.maxSlotBytes),
    "maxModuleBytes=" + String(profile.maxModuleBytes),
    "maxInputBytes=" + String(profile.maxInputBytes),
    "maxStackDepth=" + String(profile.maxStackDepth),
    "maxCallDepth=" + String(profile.maxCallDepth),
    "maxLocals=" + String(profile.maxLocals),
    "trapByte=" + String(profile.trapByte),
    "endByte=" + String(profile.endByte),
    "paddedLebBytes=" + String(profile.paddedLebBytes),
    "simd=" + (profile.simd ? "1" : "0"),
    "threads=" + (profile.threads === true ? "1" : "0"),
    "strictKernel=" + (profile.strictKernel === true ? "1" : "0"),
    "memory=" + encodeStr(JSON.stringify(profile.memory)),
    "imports=" + encodeStr(JSON.stringify(profile.imports)),
    "sideEffects=" + encodeStrList(profile.allowedSideEffects),
    "fixtureMount=" + (profile.fixtureMountPath === null ? "null" : "str:" + encodeStr(profile.fixtureMountPath)),
    "fixtureRO=" + (profile.fixtureReadOnly ? "1" : "0"),
  ];
  return sha256Text(parts.join(";"));
}

function serializeFuncSelector(sel: string | number | null | undefined): string {
  if (sel === undefined) return "undef";
  if (sel === null) return "null";
  if (typeof sel === "number") return "num:" + String(sel);
  return "str:" + encodeStr(sel);
}

function serializeSubRegions(regions: readonly WasmMemorySubRegion[] | undefined): string {
  if (regions === undefined) return "undef";
  const parts: string[] = [];
  for (let i = 0; i < regions.length; i++) {
    const r = regions[i] as WasmMemorySubRegion;
    parts.push(
      "n=" +
        encodeStr(r.name) +
        ";b=" +
        String(r.base) +
        ";s=" +
        String(r.size) +
        ";a=" +
        encodeStr(r.access) +
        ";m=" +
        String(r.memIdx ?? 0),
    );
  }
  return encodeStrList(parts);
}

function serializeEntryAbiPrecondition(pre: WasmEntryAbiPrecondition | null | undefined): string {
  if (pre === undefined) return "undef";
  if (pre === null) return "null";
  if (pre.kind === "none") return "none";
  if (pre.kind === "ptr_len") {
    return (
      "ptr_len:" +
      String(pre.ptrParam) +
      ":" +
      String(pre.lenParam) +
      ":" +
      String(pre.maxLen) +
      ":" +
      String(pre.ptrAlign) +
      (pre.ptrRegion !== undefined ? ":r=" + encodeStr(pre.ptrRegion) : "")
    );
  }
  const bufParts: string[] = [];
  for (let i = 0; i < pre.buffers.length; i++) {
    const b = pre.buffers[i]!;
    bufParts.push(
      String(b.ptrParam) +
        ":" +
        String(b.lenParam) +
        ":" +
        String(b.maxLen) +
        ":" +
        String(b.ptrAlign) +
        (b.ptrRegion !== undefined ? ":r=" + encodeStr(b.ptrRegion) : ""),
    );
  }
  const pairParts: string[] = [];
  if (pre.disjointPairs !== undefined) {
    for (let i = 0; i < pre.disjointPairs.length; i++) {
      const p = pre.disjointPairs[i]!;
      pairParts.push(String(p[0]) + "-" + String(p[1]));
    }
  }
  return "multi_ptr_len:" + encodeStrList(bufParts) + ":dp=" + encodeStrList(pairParts);
}

function serializeEntryPreconditionsByExport(
  list: readonly WasmEntryPreconditionByExport[] | null | undefined,
): string {
  if (list === undefined) return "undef";
  if (list === null) return "null";
  const parts: string[] = [];
  for (let i = 0; i < list.length; i++) {
    const item = list[i]!;
    parts.push(encodeStr(item.exportName) + "=" + serializeEntryAbiPrecondition(item.precondition));
  }
  return encodeStrList(parts);
}

/**
 * Computes the `wasm-mod-v1` cache key, or returns `null` when caching is ineligible
 * (`waiverChecker !== null`, `wasm32-threads`, `wasm64`, `checkRaceFreedom`, `ownership`, or `hostImports`).
 */
export function buildWasmModuleCacheKey(
  verifyCache: VerifyCacheCapability,
  profile: WasmProfile,
  moduleSha256: string,
  options: WasmModuleVerifyOptions,
  features: WasmFeatureSet,
): string | null {
  if (options.waiverChecker !== undefined && options.waiverChecker !== null) {
    return null;
  }
  // Exclude wasm32-threads, wasm64, race-freedom ownership checks, opt-in bounded recursion, operator host imports, and WASI grants fail-closed.
  if (
    profile.threads === true ||
    profile.memory.addressType === "i64" ||
    options.checkRaceFreedom === true ||
    (options.ownership !== undefined && options.ownership !== null) ||
    (options.hostImports !== undefined && options.hostImports.length > 0) ||
    (options.wasiGrants !== undefined && options.wasiGrants.length > 0) ||
    (options.recursion !== undefined && options.recursion !== null) ||
    (options.recursionByFunc !== undefined && options.recursionByFunc !== null)
  ) {
    return null;
  }

  const assumeTriState =
    options.assumeLeafAbi === undefined ? "undef" : options.assumeLeafAbi ? "true" : "false";
  const exportNameEnc =
    options.entryExportName === undefined
      ? "undef"
      : options.entryExportName === null
        ? "null"
        : "str:" + encodeStr(options.entryExportName);
  const ptrAlignEnc = options.ptrAlign === undefined ? "undef" : String(options.ptrAlign);
  const featureList = wasmFeatureList(features);

  const optionsDigest = sha256Text(
    [
      "wasm-mod-v1",
      "prof=" + computeWasmProfileDigest(profile),
      "sel=" + serializeFuncSelector(options.funcSelector),
      "sub=" + serializeSubRegions(options.memorySubRegions),
      "assume=" + assumeTriState,
      "entryPre=" + serializeEntryAbiPrecondition(options.entryAbiPrecondition),
      "entryExp=" + exportNameEnc,
      "entryPreByExp=" + serializeEntryPreconditionsByExport(options.entryPreconditionsByExport),
      "ptrAlign=" + ptrAlignEnc,
      "workerOnly=" + (options.workerOnly === true ? "1" : "0"),
      "skipOracle=" + (options.skipOracle === true ? "1" : "0"),
      "grow=" + (options.allowBoundedMemoryGrow === true ? "1" : "0"),
      "feat=" + encodeStrList(featureList),
    ].join(";"),
  );

  return computeVerifyCacheKey({
    verifierFp: verifyCache.verifierFp,
    unit: "wasm-mod-v1",
    toolVersion: verifyCache.toolVersion,
    target: profile.target,
    optionsDigest,
    inputDigest: moduleSha256,
  });
}

export function serializeCachedWasmPayload(payload: CachedWasmModulePayload): string {
  return JSON.stringify(payload);
}

function asBool(v: JsonValue | null): boolean | null {
  if (v === null || v.kind !== "bool") return null;
  return v.value;
}

export function parseCachedWasmPayload(raw: string): CachedWasmModulePayload | null {
  const parsed = parseJson(raw);
  if (!parsed.ok) return null;
  const root = asObj(parsed.value);
  if (root === null) return null;

  const msgV = objGet(root, "message");
  const message = msgV !== null ? asString(msgV) : null;
  if (message === null) return null;

  const funcIdxV = objGet(root, "funcIndex");
  let funcIndex: number | null = null;
  if (funcIdxV !== null && funcIdxV.kind !== "null") {
    const n = asSafeInt(funcIdxV);
    if (n === null || n < 0) return null;
    funcIndex = n;
  }

  const factsV = objGet(root, "facts");
  const fObj = factsV !== null ? asObj(factsV) : null;
  if (fObj === null) return null;

  const bytes = asSafeInt(objGet(fObj, "bytes") ?? { kind: "null" });
  const instructions = asSafeInt(objGet(fObj, "instructions") ?? { kind: "null" });
  const locals = asSafeInt(objGet(fObj, "locals") ?? { kind: "null" });
  const loops = asSafeInt(objGet(fObj, "loops") ?? { kind: "null" });
  const boundedLoops = asSafeInt(objGet(fObj, "boundedLoops") ?? { kind: "null" });
  const calls = asSafeInt(objGet(fObj, "calls") ?? { kind: "null" });
  const memoryOps = asSafeInt(objGet(fObj, "memoryOps") ?? { kind: "null" });
  const maxStackDepth = asSafeInt(objGet(fObj, "maxStackDepth") ?? { kind: "null" });
  const memoryBytes = asSafeInt(objGet(fObj, "memoryBytes") ?? { kind: "null" });
  const usesSimd = asBool(objGet(fObj, "usesSimd"));
  const writesMemory = asBool(objGet(fObj, "writesMemory"));

  if (
    bytes === null ||
    instructions === null ||
    locals === null ||
    loops === null ||
    boundedLoops === null ||
    calls === null ||
    memoryOps === null ||
    maxStackDepth === null ||
    memoryBytes === null ||
    usesSimd === null ||
    writesMemory === null
  ) {
    return null;
  }

  const indirectV = objGet(fObj, "indirectCalls");
  let indirectCallsVal: number | undefined = undefined;
  if (indirectV !== null && indirectV.kind !== "null") {
    const n = asSafeInt(indirectV);
    if (n === null || n < 0) return null;
    indirectCallsVal = n;
  }

  const facts: WasmLeafFacts =
    indirectCallsVal !== undefined
      ? {
          bytes,
          instructions,
          locals,
          loops,
          boundedLoops,
          calls,
          indirectCalls: indirectCallsVal,
          memoryOps,
          maxStackDepth,
          usesSimd,
          writesMemory,
          memoryBytes,
        }
      : {
          bytes,
          instructions,
          locals,
          loops,
          boundedLoops,
          calls,
          memoryOps,
          maxStackDepth,
          usesSimd,
          writesMemory,
          memoryBytes,
        };

  const maxGrowV = objGet(fObj, "maxGrowPages");
  if (maxGrowV !== null && maxGrowV.kind !== "null") {
    const n = asSafeInt(maxGrowV);
    if (n === null || n < 0) return null;
    facts.maxGrowPages = n;
  }
  const tailV = objGet(fObj, "usesTailCalls");
  if (tailV !== null && tailV.kind !== "null") {
    const b = asBool(tailV);
    if (b === null) return null;
    if (b === true) facts.usesTailCalls = true;
  }

  const oracleUsed = asBool(objGet(root, "oracleUsed"));
  const oracleNameV = objGet(root, "oracleName");
  let oracleName: string | null = null;
  if (oracleNameV !== null && oracleNameV.kind !== "null") {
    const s = asString(oracleNameV);
    if (s === null) return null;
    oracleName = s;
  }
  const oracleChecked = asSafeInt(objGet(root, "oracleChecked") ?? { kind: "null" });
  if (oracleUsed === null || oracleChecked === null || oracleChecked < 0) return null;

  return {
    message,
    funcIndex,
    facts,
    oracleUsed,
    oracleName,
    oracleChecked,
  };
}

export function reconstructWasmCacheResult(
  base: WasmLeafVerifyResult,
  cached: CachedWasmModulePayload,
): WasmLeafVerifyResult {
  return {
    ...base,
    ok: true,
    code: "verified",
    message: cached.message,
    leaf: {
      ...base.leaf,
      funcIndex: cached.funcIndex,
    },
    facts: cached.facts,
    oracle: {
      used: cached.oracleUsed,
      name: cached.oracleName,
      checked: cached.oracleChecked,
    },
    waived: undefined,
    hostImportAssumptions: undefined,
    race_freedom: base.race_freedom,
    ownership_partition: undefined,
    race_freedom_assumptions: undefined,
    lifecycle_gate: undefined,
    rodata_memory1: undefined,
  };
}
