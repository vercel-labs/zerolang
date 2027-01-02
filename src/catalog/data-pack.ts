/**
 * Closed schema and fail-closed validator for sealed external read-only data packs
 * (`data-pack.json`, schema `zerolang-data-pack-v1`) inside `kind: "data"` catalog bundles.
 *
 * Covers read-only lookup tables larger than small inline constants (e.g., Brotli's
 * 122,784 B static dictionary, Unicode UCD/CLDR packs, IANA tzdata packs) with mandatory
 * SHA-256 table seals, license/upstream provenance, alignment bounds, and path confinement.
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

export const DATA_PACK_SCHEMA = "zerolang-data-pack-v1";
export const DATA_PACK_FILENAME = "data-pack.json";

/** Recommended ceiling for pinned inline routine `rodata` (256 KiB). */
export const PINNED_RODATA_TIER_MAX_BYTES = 262_144;
/** Maximum combined byte size of all sealed tables in a single `kind: "data"` pack (16 MiB). */
export const MAX_DATA_PACK_TOTAL_BYTES = 16 * 1024 * 1024;
export const MAX_DATA_PACK_TABLES = 64;

export type DataPackFormat = "raw-table" | "tzif-pack" | "ucd-pack" | "cldr-pack" | "lookup-trie";

export const DATA_PACK_FORMATS: readonly DataPackFormat[] = [
  "raw-table",
  "tzif-pack",
  "ucd-pack",
  "cldr-pack",
  "lookup-trie",
];

const PACK_ID_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*$/;
const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const TABLE_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const DATA_PATH_RE = /^data\/[a-z0-9][a-z0-9._-]{0,127}$/;
const VALID_ALIGN: readonly number[] = [1, 2, 4, 8, 16, 32, 64, 4096];

export type DataPackTableSpec = {
  readonly name: string;
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly align: 1 | 2 | 4 | 8 | 16 | 32 | 64 | 4096;
  readonly record_bytes?: number;
};

export type DataPackManifest = {
  readonly schema: "zerolang-data-pack-v1";
  readonly id: string;
  readonly version: string;
  readonly format: DataPackFormat;
  readonly license: string;
  readonly upstream_source: string;
  readonly tables: readonly DataPackTableSpec[];
  readonly total_bytes: number;
};

function checkAllowedPackKeys(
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

/** Validates a `data-pack.json` (`zerolang-data-pack-v1`) JSON tree fail-closed. */
export function validateDataPack(raw: JsonValue): ValidationResult<DataPackManifest> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "data-pack must be a JSON object" }] };
  }
  checkAllowedPackKeys(
    root,
    ["schema", "id", "version", "format", "license", "upstream_source", "tables"],
    "",
    errors,
  );

  const schema = asString(objGet(root, "schema"));
  if (schema !== DATA_PACK_SCHEMA) {
    errors.push({ path: "schema", message: `schema must be "${DATA_PACK_SCHEMA}"` });
  }
  const id = asString(objGet(root, "id"));
  if (id === null || !PACK_ID_RE.test(id)) {
    errors.push({ path: "id", message: "id must match <domain>/<name> (lowercase ASCII)" });
  }
  const version = asString(objGet(root, "version"));
  if (version === null || !SEMVER_RE.test(version)) {
    errors.push({ path: "version", message: "version must be strict semver X.Y.Z" });
  }
  const format = asString(objGet(root, "format"));
  if (format === null || (DATA_PACK_FORMATS as readonly string[]).indexOf(format) < 0) {
    errors.push({
      path: "format",
      message: 'format must be one of "raw-table", "tzif-pack", "ucd-pack", "cldr-pack", or "lookup-trie"',
    });
  }
  const license = asString(objGet(root, "license"));
  if (license === null || license.trim().length === 0 || license.length > 128) {
    errors.push({ path: "license", message: "license must be a non-empty string up to 128 characters" });
  }
  const upstream = asString(objGet(root, "upstream_source"));
  if (upstream === null || upstream.trim().length === 0 || upstream.length > 256) {
    errors.push({
      path: "upstream_source",
      message: "upstream_source must be a non-empty string up to 256 characters",
    });
  }

  const rawTables = asArr(objGet(root, "tables"));
  const tables: DataPackTableSpec[] = [];
  let totalBytes = 0;
  if (rawTables === null || rawTables.length === 0) {
    errors.push({ path: "tables", message: "tables must be a non-empty array" });
  } else {
    if (rawTables.length > MAX_DATA_PACK_TABLES) {
      errors.push({
        path: "tables",
        message: `tables exceeds maximum of ${String(MAX_DATA_PACK_TABLES)} entries`,
      });
    }
    const seenNames = new Set<string>();
    const seenPaths = new Set<string>();
    for (let i = 0; i < rawTables.length; i++) {
      const p = `tables[${String(i)}]`;
      const item = asObj(rawTables[i]!);
      if (item === null) {
        errors.push({ path: p, message: "table entry must be an object" });
        continue;
      }
      checkAllowedPackKeys(item, ["name", "path", "sha256", "bytes", "align", "record_bytes"], p, errors);
      const name = asString(objGet(item, "name"));
      const tPath = asString(objGet(item, "path"));
      const sha = asString(objGet(item, "sha256"));
      const bytes = asSafeInt(objGet(item, "bytes"));
      const align = asSafeInt(objGet(item, "align"));
      const rawRec = objGet(item, "record_bytes");

      if (name === null || !TABLE_NAME_RE.test(name)) {
        errors.push({ path: p + ".name", message: "name must be a lowercase identifier (<= 64 chars)" });
      } else if (seenNames.has(name)) {
        errors.push({ path: p + ".name", message: `duplicate table name ${name}` });
      } else {
        seenNames.add(name);
      }

      if (
        tPath === null ||
        !DATA_PATH_RE.test(tPath) ||
        tPath.indexOf("..") >= 0 ||
        tPath.endsWith(".hex") ||
        tPath.endsWith(".wasm")
      ) {
        errors.push({
          path: p + ".path",
          message: "path must be a safe binary data file under data/ (no .., .hex, or .wasm)",
        });
      } else if (seenPaths.has(tPath)) {
        errors.push({ path: p + ".path", message: `duplicate table path ${tPath}` });
      } else {
        seenPaths.add(tPath);
      }

      if (sha === null || !SHA256_RE.test(sha)) {
        errors.push({ path: p + ".sha256", message: "sha256 must be sha256:<64 lowercase hex>" });
      }
      if (bytes === null || bytes < 1 || bytes > MAX_DATA_PACK_TOTAL_BYTES) {
        errors.push({
          path: p + ".bytes",
          message: `bytes must be an integer in [1, ${String(MAX_DATA_PACK_TOTAL_BYTES)}]`,
        });
      } else {
        totalBytes += bytes;
      }
      if (align === null || VALID_ALIGN.indexOf(align) < 0) {
        errors.push({ path: p + ".align", message: "align must be a power of two in [1..64] or 4096" });
      }
      let recordBytes: number | undefined = undefined;
      if (rawRec !== null && rawRec.kind !== "null") {
        const rb = asSafeInt(rawRec);
        if (rb === null || rb < 1 || (bytes !== null && bytes % rb !== 0)) {
          errors.push({
            path: p + ".record_bytes",
            message: "record_bytes must be a positive integer dividing bytes evenly",
          });
        } else {
          recordBytes = rb;
        }
      }

      if (
        name !== null &&
        tPath !== null &&
        sha !== null &&
        bytes !== null &&
        align !== null &&
        VALID_ALIGN.indexOf(align) >= 0
      ) {
        const typedAlign = align as 1 | 2 | 4 | 8 | 16 | 32 | 64 | 4096;
        if (recordBytes !== undefined) {
          tables.push({ name, path: tPath, sha256: sha, bytes, align: typedAlign, record_bytes: recordBytes });
        } else {
          tables.push({ name, path: tPath, sha256: sha, bytes, align: typedAlign });
        }
      }
    }
    if (totalBytes > MAX_DATA_PACK_TOTAL_BYTES) {
      errors.push({
        path: "tables",
        message: `total data-pack size (${String(totalBytes)} B) exceeds ${String(MAX_DATA_PACK_TOTAL_BYTES)}-byte cap`,
      });
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      schema: DATA_PACK_SCHEMA,
      id: id as string,
      version: version as string,
      format: format as DataPackFormat,
      license: license as string,
      upstream_source: upstream as string,
      tables,
      total_bytes: totalBytes,
    },
  };
}
