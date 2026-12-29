/**
 * Signed/sealed catalog revocation registry (`catalog/yanked.json`, schema `zerolang-yanked-v1`)
 * and reverse dependent-closure enumeration (`zero catalog dependents`).
 *
 * Immutable catalog bundles are never deleted or overwritten in place; instead, a vulnerable
 * bundle digest is recorded in `yanked.json` with an advisory ID and optional replacement.
 * `catalog place` and `verify --project` refuse yanked digests fail-closed by default, and a
 * malformed or symlinked `yanked.json` always fails closed (`catalog-yanked-invalid`).
 */
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
} from "node:fs";
import { join, resolve } from "node:path";

import {
  asArr,
  asObj,
  asString,
  objGet,
  parseJson,
  type JsonObject,
  type JsonValue,
} from "./json.ts";
import type { SchemaIssue, ValidationResult } from "./schema.ts";
import { discoverCatalogBundleDirs, resolveV3BundleContext } from "./layout.ts";
import { readContainedRegularFile, sha256Buffer } from "./validate.ts";

export const YANKED_SCHEMA = "zerolang-yanked-v1";
export const YANKED_FILENAME = "yanked.json";
export const MAX_YANKED_ENTRIES = 4096;
export const MAX_YANKED_BYTES = 1024 * 1024;

const YANKED_O_NOFOLLOW: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const YANKED_O_NONBLOCK: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const YANKED_OPEN_FLAGS: number = constants.O_RDONLY | YANKED_O_NOFOLLOW | YANKED_O_NONBLOCK;

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const ROUTINE_ID_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*$/;
const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/;
const REPLACED_BY_RE = /^[a-z][a-z0-9_-]*\/[a-z][a-z0-9_]*@(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;

export type YankedEntry = {
  readonly bundle_digest: string;
  readonly id: string;
  readonly version: string;
  readonly advisory_id: string;
  readonly reason: string;
  readonly replaced_by?: string;
};

export type YankedRegistry = {
  readonly schema: "zerolang-yanked-v1";
  readonly entries: readonly YankedEntry[];
};

export type LoadedYankedRegistry =
  | {
      readonly ok: true;
      readonly entries: readonly YankedEntry[];
      readonly byDigest: ReadonlyMap<string, YankedEntry>;
    }
  | {
      readonly ok: false;
      readonly code: "catalog-yanked-invalid";
      readonly message: string;
    };

function checkAllowedYankedKeys(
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

/** Validates a `yanked.json` (`zerolang-yanked-v1`) JSON tree fail-closed. */
export function validateYankedRegistry(raw: JsonValue): ValidationResult<YankedRegistry> {
  const errors: SchemaIssue[] = [];
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, errors: [{ path: "", message: "yanked registry must be a JSON object" }] };
  }
  checkAllowedYankedKeys(root, ["schema", "entries"], "", errors);

  const schema = asString(objGet(root, "schema"));
  if (schema !== YANKED_SCHEMA) {
    errors.push({ path: "schema", message: `schema must be "${YANKED_SCHEMA}"` });
  }

  const rawEntries = asArr(objGet(root, "entries"));
  const entries: YankedEntry[] = [];
  if (rawEntries === null) {
    errors.push({ path: "entries", message: "entries must be an array" });
  } else {
    if (rawEntries.length > MAX_YANKED_ENTRIES) {
      errors.push({
        path: "entries",
        message: `entries exceeds maximum of ${String(MAX_YANKED_ENTRIES)}`,
      });
    }
    const seenDigests = new Set<string>();
    for (let i = 0; i < rawEntries.length; i++) {
      const p = `entries[${String(i)}]`;
      const item = asObj(rawEntries[i]!);
      if (item === null) {
        errors.push({ path: p, message: "yanked entry must be an object" });
        continue;
      }
      checkAllowedYankedKeys(
        item,
        ["bundle_digest", "id", "version", "advisory_id", "reason", "replaced_by"],
        p,
        errors,
      );
      const bundleDigest = asString(objGet(item, "bundle_digest"));
      const id = asString(objGet(item, "id"));
      const version = asString(objGet(item, "version"));
      const advisoryId = asString(objGet(item, "advisory_id"));
      const reason = asString(objGet(item, "reason"));
      const rawReplaced = objGet(item, "replaced_by");

      if (bundleDigest === null || !SHA256_RE.test(bundleDigest)) {
        errors.push({ path: p + ".bundle_digest", message: "bundle_digest must be sha256:<64 lowercase hex>" });
      } else if (seenDigests.has(bundleDigest)) {
        errors.push({ path: p + ".bundle_digest", message: `duplicate yanked digest ${bundleDigest}` });
      } else {
        seenDigests.add(bundleDigest);
      }
      if (id === null || !ROUTINE_ID_RE.test(id)) {
        errors.push({ path: p + ".id", message: "id must match <domain>/<name> (lowercase ASCII)" });
      }
      if (version === null || !SEMVER_RE.test(version)) {
        errors.push({ path: p + ".version", message: "version must be strict semver X.Y.Z" });
      }
      if (advisoryId === null || !ADVISORY_ID_RE.test(advisoryId)) {
        errors.push({
          path: p + ".advisory_id",
          message: "advisory_id must be 2..64 ASCII alphanumeric/dot/underscore/hyphen characters",
        });
      }
      if (reason === null || reason.trim().length === 0 || reason.length > 512) {
        errors.push({ path: p + ".reason", message: "reason must be a non-empty string up to 512 characters" });
      }
      let replacedBy: string | undefined = undefined;
      if (rawReplaced !== null && rawReplaced.kind !== "null") {
        const rb = asString(rawReplaced);
        if (rb === null || !REPLACED_BY_RE.test(rb)) {
          errors.push({ path: p + ".replaced_by", message: "replaced_by must match <domain>/<name>@X.Y.Z" });
        } else {
          replacedBy = rb;
        }
      }
      if (
        bundleDigest !== null &&
        id !== null &&
        version !== null &&
        advisoryId !== null &&
        reason !== null
      ) {
        if (replacedBy !== undefined) {
          entries.push({
            bundle_digest: bundleDigest,
            id,
            version,
            advisory_id: advisoryId,
            reason,
            replaced_by: replacedBy,
          });
        } else {
          entries.push({
            bundle_digest: bundleDigest,
            id,
            version,
            advisory_id: advisoryId,
            reason,
          });
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: { schema: YANKED_SCHEMA, entries } };
}

/**
 * Loads `<catalogDir>/yanked.json` safely without following symlinks.
 * Returns an empty registry when `yanked.json` does not exist; fails closed on any
 * symlink, non-regular file, group/world-writable POSIX file, or invalid JSON/schema.
 */
export function loadYankedRegistry(catalogDir: string): LoadedYankedRegistry {
  const absRoot = resolve(catalogDir);
  const yankedPath = join(absRoot, YANKED_FILENAME);
  let lst: ReturnType<typeof lstatSync>;
  try {
    lst = lstatSync(yankedPath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.indexOf("ENOENT") >= 0 || msg.indexOf("ENOTDIR") >= 0) {
      return { ok: true, entries: [], byDigest: new Map<string, YankedEntry>() };
    }
    return { ok: false, code: "catalog-yanked-invalid", message: `cannot stat ${YANKED_FILENAME}: ${msg}` };
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    return {
      ok: false,
      code: "catalog-yanked-invalid",
      message: `${YANKED_FILENAME} must be a regular file (symlinks and special files are refused)`,
    };
  }
  if (process.platform !== "win32" && typeof process.getuid === "function") {
    const uid = process.getuid();
    if (lst.uid !== uid && lst.uid !== 0) {
      return {
        ok: false,
        code: "catalog-yanked-invalid",
        message: `${YANKED_FILENAME} is owned by untrusted uid ${String(lst.uid)}`,
      };
    }
    if ((lst.mode & 0o022) !== 0) {
      return {
        ok: false,
        code: "catalog-yanked-invalid",
        message: `${YANKED_FILENAME} is group- or world-writable (refused)`,
      };
    }
  }
  if (lst.size > MAX_YANKED_BYTES) {
    return {
      ok: false,
      code: "catalog-yanked-invalid",
      message: `${YANKED_FILENAME} exceeds maximum size of ${String(MAX_YANKED_BYTES)} bytes`,
    };
  }
  let text: string;
  let fd = -1;
  try {
    fd = openSync(yankedPath, YANKED_OPEN_FLAGS);
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      return {
        ok: false,
        code: "catalog-yanked-invalid",
        message: `${YANKED_FILENAME} must be a regular file (symlinks and special files are refused)`,
      };
    }
    if (process.platform !== "win32" && typeof process.getuid === "function") {
      const uid = process.getuid();
      if (fst.uid !== uid && fst.uid !== 0) {
        return {
          ok: false,
          code: "catalog-yanked-invalid",
          message: `${YANKED_FILENAME} is owned by untrusted uid ${String(fst.uid)}`,
        };
      }
      if ((fst.mode & 0o022) !== 0) {
        return {
          ok: false,
          code: "catalog-yanked-invalid",
          message: `${YANKED_FILENAME} is group- or world-writable (refused)`,
        };
      }
    }
    if (fst.size > MAX_YANKED_BYTES) {
      return {
        ok: false,
        code: "catalog-yanked-invalid",
        message: `${YANKED_FILENAME} exceeds maximum size of ${String(MAX_YANKED_BYTES)} bytes`,
      };
    }
    const buf = Buffer.allocUnsafe(MAX_YANKED_BYTES + 1);
    let totalRead = 0;
    while (totalRead < buf.length) {
      const n = readSync(fd, buf, totalRead, buf.length - totalRead, null);
      if (n <= 0) break;
      totalRead += n;
    }
    if (totalRead > MAX_YANKED_BYTES) {
      return {
        ok: false,
        code: "catalog-yanked-invalid",
        message: `${YANKED_FILENAME} exceeds maximum size of ${String(MAX_YANKED_BYTES)} bytes`,
      };
    }
    text = buf.subarray(0, totalRead).toString("utf8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, code: "catalog-yanked-invalid", message: `cannot read ${YANKED_FILENAME}: ${msg}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
  const parsed = parseJson(text);
  if (!parsed.ok) {
    return {
      ok: false,
      code: "catalog-yanked-invalid",
      message: `${YANKED_FILENAME}: invalid JSON: ${parsed.message}`,
    };
  }
  const checked = validateYankedRegistry(parsed.value);
  if (!checked.ok) {
    const first = checked.errors[0]!;
    return {
      ok: false,
      code: "catalog-yanked-invalid",
      message: `${YANKED_FILENAME}${first.path.length > 0 ? "." + first.path : ""}: ${first.message}`,
    };
  }
  const byDigest = new Map<string, YankedEntry>();
  for (let i = 0; i < checked.value.entries.length; i++) {
    const e = checked.value.entries[i]!;
    byDigest.set(e.bundle_digest, e);
  }
  return { ok: true, entries: checked.value.entries, byDigest };
}

/** Formats a fail-closed refusal for a yanked catalog bundle digest. */
export function formatYankedRefusal(entry: YankedEntry): {
  readonly ok: false;
  readonly code: "catalog-bundle-yanked";
  readonly message: string;
} {
  const repl = entry.replaced_by !== undefined ? `; replace with ${entry.replaced_by}` : "";
  return {
    ok: false,
    code: "catalog-bundle-yanked",
    message:
      `bundle ${entry.id}@${entry.version} (${entry.bundle_digest}) is yanked under advisory ` +
      `${entry.advisory_id}: ${entry.reason}${repl}`,
  };
}

export type DependentBundleSummary = {
  readonly id: string;
  readonly version: string;
  readonly bundle_digest: string;
  readonly depth: number;
};

export type CatalogDependentsReport =
  | {
      readonly ok: true;
      readonly query_kind: "digest" | "id";
      readonly query: string;
      readonly matched_bundles: readonly {
        readonly id: string;
        readonly version: string;
        readonly bundle_digest: string;
      }[];
      readonly yanked: YankedEntry | null;
      readonly direct_dependents: readonly DependentBundleSummary[];
      readonly transitive_dependents: readonly DependentBundleSummary[];
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

type IndexedBundle = {
  readonly id: string;
  readonly version: string;
  readonly key: string;
  readonly bundle_digest: string;
  readonly deps: readonly { readonly id: string; readonly version: string; readonly bundle_digest: string }[];
};

function scanCatalogDependencyIndex(catalogDir: string): { ok: true; bundles: IndexedBundle[] } | { ok: false; code: string; message: string } {
  const absRoot = resolve(catalogDir);
  let realRoot = absRoot;
  try {
    realRoot = realpathSync(absRoot);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, code: "bundle-unknown", message: `cannot open catalog directory ${absRoot}: ${msg}` };
  }
  const bundles: IndexedBundle[] = [];
  let discovered: ReturnType<typeof discoverCatalogBundleDirs>;
  try {
    readdirSync(realRoot);
    discovered = discoverCatalogBundleDirs(realRoot);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, code: "bundle-unknown", message: `cannot list catalog directory ${realRoot}: ${msg}` };
  }
  for (let di = 0; di < discovered.length; di++) {
    const entry = discovered[di]!;
    const bdir = entry.absDir;
    const v3Ctx = resolveV3BundleContext(bdir);
    let id: string | null = null;
    let version: string | null = null;
    let digest: string | null = null;
    const deps: { readonly id: string; readonly version: string; readonly bundle_digest: string }[] = [];

    if (v3Ctx !== null) {
      let rootReal: string;
      try {
        rootReal = realpathSync(v3Ctx.bundleRoot);
      } catch {
        continue;
      }
      const manLoaded = readContainedRegularFile(rootReal, v3Ctx.manifestPath);
      if (manLoaded.ok === false) continue;
      const manParsed = parseJson(manLoaded.data.toString("utf8"));
      if (!manParsed.ok) continue;
      const mObj = asObj(manParsed.value);
      if (mObj === null) continue;
      version = asString(objGet(mObj, "version"));
      const archesObj = asObj(objGet(mObj, "arches"));
      const archEntry = archesObj !== null ? asObj(objGet(archesObj, v3Ctx.archKey)) : null;
      if (archEntry === null) continue;
      id = asString(objGet(archEntry, "id"));
      digest = asString(objGet(archEntry, "bundle_digest"));
      const depsRoot = asObj(objGet(archEntry, "deps"));
      const depsArr = depsRoot !== null ? asArr(objGet(depsRoot, "deps")) : null;
      if (depsArr !== null) {
        for (let k = 0; k < depsArr.length; k++) {
          const dObj = asObj(depsArr[k]!);
          if (dObj === null) continue;
          const did = asString(objGet(dObj, "id"));
          const dver = asString(objGet(dObj, "version"));
          const dsha = asString(objGet(dObj, "bundle_digest"));
          if (did !== null && dver !== null && dsha !== null) {
            deps.push({ id: did, version: dver, bundle_digest: dsha });
          }
        }
      }
    } else {
      const manLoaded = readContainedRegularFile(bdir, join(bdir, "manifest.json"));
      if (manLoaded.ok === false) continue;
      const manParsed = parseJson(manLoaded.data.toString("utf8"));
      if (!manParsed.ok) continue;
      const mObj = asObj(manParsed.value);
      if (mObj === null) continue;
      id = asString(objGet(mObj, "id"));
      version = asString(objGet(mObj, "version"));
      digest = asString(objGet(mObj, "bundle_digest"));
      const filesObj = asObj(objGet(mObj, "files"));
      const sealedDepsSha = filesObj !== null ? asString(objGet(filesObj, "deps.json")) : null;
      if (sealedDepsSha !== null) {
        const depsLoaded = readContainedRegularFile(bdir, join(bdir, "deps.json"));
        if (depsLoaded.ok && sha256Buffer(depsLoaded.data) === sealedDepsSha) {
          const depsParsed = parseJson(depsLoaded.data.toString("utf8"));
          const depsRoot = depsParsed.ok ? asObj(depsParsed.value) : null;
          const depsArr = depsRoot !== null ? asArr(objGet(depsRoot, "deps")) : null;
          if (depsArr !== null) {
            for (let k = 0; k < depsArr.length; k++) {
              const dObj = asObj(depsArr[k]!);
              if (dObj === null) continue;
              const did = asString(objGet(dObj, "id"));
              const dver = asString(objGet(dObj, "version"));
              const dsha = asString(objGet(dObj, "bundle_digest"));
              if (did !== null && dver !== null && dsha !== null) {
                deps.push({ id: did, version: dver, bundle_digest: dsha });
              }
            }
          }
        }
      }
    }
    if (id === null || version === null || digest === null) continue;
    bundles.push({ id, version, key: `${id}@${version}`, bundle_digest: digest, deps });
  }
  return { ok: true, bundles };
}

/**
 * Enumerates direct and transitive catalog dependents for a given `bundle_digest` or `id[@version]`.
 */
export function findCatalogDependents(
  catalogDir: string,
  query: { readonly digest?: string | null; readonly id?: string | null },
): CatalogDependentsReport {
  const yankedRes = loadYankedRegistry(catalogDir);
  if (yankedRes.ok === false) {
    return yankedRes;
  }
  const idxRes = scanCatalogDependencyIndex(catalogDir);
  if (idxRes.ok === false) {
    return idxRes;
  }

  const bundles = idxRes.bundles;
  const byDigest = new Map<string, IndexedBundle>();
  const byKey = new Map<string, IndexedBundle>();
  for (let i = 0; i < bundles.length; i++) {
    const b = bundles[i]!;
    byDigest.set(b.bundle_digest, b);
    byKey.set(b.key, b);
  }

  const seedDigests = new Set<string>();
  const seedKeys = new Set<string>();
  const matched: { readonly id: string; readonly version: string; readonly bundle_digest: string }[] = [];
  let yankedHit: YankedEntry | null = null;
  let queryKind: "digest" | "id" = "digest";
  let queryStr = "";

  if (query.digest !== undefined && query.digest !== null && query.digest.length > 0) {
    queryKind = "digest";
    queryStr = query.digest;
    seedDigests.add(query.digest);
    const y = yankedRes.byDigest.get(query.digest);
    if (y !== undefined) {
      yankedHit = y;
      seedKeys.add(`${y.id}@${y.version}`);
    }
    const found = byDigest.get(query.digest);
    if (found !== undefined) {
      seedKeys.add(found.key);
      matched.push({ id: found.id, version: found.version, bundle_digest: found.bundle_digest });
    }
  } else if (query.id !== undefined && query.id !== null && query.id.length > 0) {
    queryKind = "id";
    queryStr = query.id;
    const at = query.id.indexOf("@");
    const wantId = at > 0 ? query.id.slice(0, at) : query.id;
    const wantVer = at > 0 ? query.id.slice(at + 1) : null;
    for (let i = 0; i < bundles.length; i++) {
      const b = bundles[i]!;
      if (b.id === wantId && (wantVer === null || b.version === wantVer)) {
        seedDigests.add(b.bundle_digest);
        seedKeys.add(b.key);
        matched.push({ id: b.id, version: b.version, bundle_digest: b.bundle_digest });
        if (yankedHit === null) {
          yankedHit = yankedRes.byDigest.get(b.bundle_digest) ?? null;
        }
      }
    }
  } else {
    return { ok: false, code: "usage", message: "dependents requires --digest <sha256:...> or --id <domain/name[@ver]>" };
  }

  // Reverse adjacency: dep_digest -> list of bundles that depend on it.
  const revByDigest = new Map<string, IndexedBundle[]>();
  const revByKey = new Map<string, IndexedBundle[]>();
  for (let i = 0; i < bundles.length; i++) {
    const b = bundles[i]!;
    for (let di = 0; di < b.deps.length; di++) {
      const d = b.deps[di]!;
      let listD = revByDigest.get(d.bundle_digest);
      if (listD === undefined) {
        listD = [];
        revByDigest.set(d.bundle_digest, listD);
      }
      listD.push(b);
      const dk = `${d.id}@${d.version}`;
      let listK = revByKey.get(dk);
      if (listK === undefined) {
        listK = [];
        revByKey.set(dk, listK);
      }
      listK.push(b);
    }
  }

  const visitedDepth = new Map<string, { readonly bundle: IndexedBundle; readonly depth: number }>();
  const queue: { readonly digest: string; readonly key: string; readonly depth: number }[] = [];

  for (const d of seedDigests) {
    queue.push({ digest: d, key: "", depth: 0 });
  }
  for (const k of seedKeys) {
    queue.push({ digest: "", key: k, depth: 0 });
  }

  let qHead = 0;
  while (qHead < queue.length) {
    const cur = queue[qHead]!;
    qHead += 1;
    const neighbors: IndexedBundle[] = [];
    if (cur.digest.length > 0) {
      const list = revByDigest.get(cur.digest);
      if (list !== undefined) {
        for (let i = 0; i < list.length; i++) neighbors.push(list[i]!);
      }
    }
    if (cur.key.length > 0) {
      const list = revByKey.get(cur.key);
      if (list !== undefined) {
        for (let i = 0; i < list.length; i++) neighbors.push(list[i]!);
      }
    }
    for (let i = 0; i < neighbors.length; i++) {
      const nb = neighbors[i]!;
      if (seedDigests.has(nb.bundle_digest)) continue;
      const nextDepth = cur.depth + 1;
      const prev = visitedDepth.get(nb.bundle_digest);
      if (prev === undefined || nextDepth < prev.depth) {
        visitedDepth.set(nb.bundle_digest, { bundle: nb, depth: nextDepth });
        queue.push({ digest: nb.bundle_digest, key: nb.key, depth: nextDepth });
      }
    }
  }

  const direct: DependentBundleSummary[] = [];
  const transitive: DependentBundleSummary[] = [];
  for (const entry of visitedDepth.values()) {
    const summary: DependentBundleSummary = {
      id: entry.bundle.id,
      version: entry.bundle.version,
      bundle_digest: entry.bundle.bundle_digest,
      depth: entry.depth,
    };
    transitive.push(summary);
    if (entry.depth === 1) direct.push(summary);
  }
  const cmpSummary = (a: DependentBundleSummary, b: DependentBundleSummary): number => {
    if (a.depth !== b.depth) return a.depth - b.depth;
    if (a.id !== b.id) return a.id < b.id ? -1 : 1;
    if (a.version !== b.version) return a.version < b.version ? -1 : 1;
    return a.bundle_digest < b.bundle_digest ? -1 : a.bundle_digest > b.bundle_digest ? 1 : 0;
  };
  direct.sort(cmpSummary);
  transitive.sort(cmpSummary);

  return {
    ok: true,
    query_kind: queryKind,
    query: queryStr,
    matched_bundles: matched,
    yanked: yankedHit,
    direct_dependents: direct,
    transitive_dependents: transitive,
  };
}
