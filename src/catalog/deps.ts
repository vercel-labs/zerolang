/**
 * Closed schema and fail-closed validator for verified bundle dependency manifests
 * (`deps.json`, schema `zerolang-deps-v1`).
 *
 * Bundles remain immutable and copied verbatim: dependency manifests pin exact
 * `(id, version, bundle_digest)` tuples and optional fixed-table `slot_index` entries
 * without rewriting or relocating any instruction bytes.
 */
import {
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  type JsonObject,
  type JsonValue,
} from "./json.ts";
import type { SchemaIssue, ValidationResult } from "./schema.ts";

export const DEPS_SCHEMA = "zerolang-deps-v1";
export const MAX_BUNDLE_DEPS = 64;
export const MAX_BUNDLE_DEP_DEPTH = 16;
export const MAX_DEP_SLOT_INDEX = 63;

const DEP_ID_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*$/;
const DEP_SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const DEP_SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export type CatalogDepEntry = {
  readonly id: string;
  readonly version: string;
  readonly bundle_digest: string;
  readonly slot_index?: number;
};

export type CatalogDepsManifest = {
  readonly schema: "zerolang-deps-v1";
  readonly deps: readonly CatalogDepEntry[];
};

function checkAllowedDepKeys(
  obj: JsonObject,
  allowed: readonly string[],
  path: string,
  errors: SchemaIssue[],
): void {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i]!;
    if (allowed.indexOf(k) < 0) {
      errors.push({
        path: path.length > 0 ? path + "." + k : k,
        message: "unexpected field " + k,
      });
    }
  }
}

/**
 * Validates a `deps.json` (`zerolang-deps-v1`) JSON tree. Fails closed on unknown fields,
 * malformed identifiers/digests, duplicate entries or slot indices, self-dependencies,
 * or exceeding `MAX_BUNDLE_DEPS`.
 */
export function validateDepsManifest(
  raw: JsonValue,
  selfId?: string,
  selfVersion?: string,
): ValidationResult<CatalogDepsManifest> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "deps manifest must be a JSON object" }] };
  }
  checkAllowedDepKeys(root, ["schema", "deps"], "", errors);

  const schema = asString(objGet(root, "schema"));
  if (schema !== DEPS_SCHEMA) {
    errors.push({ path: "schema", message: `schema must be "${DEPS_SCHEMA}"` });
  }

  const rawDeps = asArr(objGet(root, "deps"));
  const deps: CatalogDepEntry[] = [];
  if (rawDeps === null) {
    errors.push({ path: "deps", message: "deps must be an array" });
  } else {
    if (rawDeps.length > MAX_BUNDLE_DEPS) {
      errors.push({
        path: "deps",
        message: `deps exceeds maximum of ${String(MAX_BUNDLE_DEPS)} entries`,
      });
    }
    const seenKeys = new Set<string>();
    const seenSlots = new Set<number>();
    for (let i = 0; i < rawDeps.length; i++) {
      const p = `deps[${String(i)}]`;
      const item = asObj(rawDeps[i]!);
      if (item === null) {
        errors.push({ path: p, message: "dependency entry must be an object" });
        continue;
      }
      checkAllowedDepKeys(item, ["id", "version", "bundle_digest", "slot_index"], p, errors);
      const id = asString(objGet(item, "id"));
      const version = asString(objGet(item, "version"));
      const digest = asString(objGet(item, "bundle_digest"));
      const rawSlot = objGet(item, "slot_index");

      if (id === null || !DEP_ID_RE.test(id)) {
        errors.push({ path: p + ".id", message: "id must match <domain>/<name> (lowercase ASCII)" });
      }
      if (version === null || !DEP_SEMVER_RE.test(version)) {
        errors.push({ path: p + ".version", message: "version must be strict semver X.Y.Z" });
      }
      if (digest === null || !DEP_SHA256_RE.test(digest)) {
        errors.push({ path: p + ".bundle_digest", message: "bundle_digest must be sha256:<64 lowercase hex>" });
      }
      let slotIndex: number | undefined = undefined;
      if (rawSlot !== null && rawSlot.kind !== "null") {
        const s = asSafeInt(rawSlot);
        if (s === null || s < 0 || s > MAX_DEP_SLOT_INDEX) {
          errors.push({
            path: p + ".slot_index",
            message: `slot_index must be an integer in [0, ${String(MAX_DEP_SLOT_INDEX)}]`,
          });
        } else if (seenSlots.has(s)) {
          errors.push({ path: p + ".slot_index", message: `duplicate slot_index ${String(s)}` });
        } else {
          seenSlots.add(s);
          slotIndex = s;
        }
      }
      if (id !== null && version !== null) {
        if (selfId !== undefined && selfVersion !== undefined && id === selfId && version === selfVersion) {
          errors.push({ path: p, message: `bundle ${id}@${version} cannot depend on itself` });
        }
        const key = id + "@" + version;
        if (seenKeys.has(key)) {
          errors.push({ path: p, message: `duplicate dependency ${key}` });
        } else {
          seenKeys.add(key);
        }
      }
      if (id !== null && version !== null && digest !== null) {
        if (slotIndex !== undefined) {
          deps.push({ id, version, bundle_digest: digest, slot_index: slotIndex });
        } else {
          deps.push({ id, version, bundle_digest: digest });
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: { schema: DEPS_SCHEMA, deps } };
}
