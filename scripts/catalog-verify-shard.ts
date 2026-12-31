/**
 * Bundle-ID sharded in-process catalog verifier with verifier-fingerprint + bundle-digest
 * disk cache.
 *
 * Discovers every sealed catalog bundle (`<domain>/<name>@<ver>/manifest.json`) deterministically
 * sorted by canonical bundle ID, partitions bundles disjointly across shards, re-validates every
 * bundle's manifest seal on every run (`validateBundleDir`) before consulting the cache, and
 * verifies uncached bundles in-process via `verifyCatalogBundle`.
 *
 * `--paths-json FILE` (a JSON array of paths) and `--paths-from FILE` (one path per line)
 * narrow the target set to the bundles that contain one of the repo-relative paths, which is
 * how a pull-request run verifies only the bundles the pull request touches. A path is
 * pull-request-controlled text, so JSON is the form CI uses and a path holding a control
 * character is refused either way. `--reconcile` still checks the whole catalog layout.
 *
 * Usage:
 *   node scripts/catalog-verify-shard.ts [--shard N] [--shards M] [--list] [--reconcile]
 *     [--cache-dir DIR] [--no-cache] [--static-only] [--json] [--catalog-dir DIR]
 *     [--paths-from FILE] [--paths-json FILE]
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { MAX_JSON_CHARS, asArr, asObj, asString, objGet, parseJson } from "../src/catalog/json.ts";
import {
  discoverCatalogBundleDirs,
  findForbiddenCatalogAarch64Dirs,
  findForbiddenCatalogAreaArchDirs,
  findForbiddenCatalogTopDirs,
  resolveV3BundleContext,
} from "../src/catalog/layout.ts";
import { readBundleContractJson, readContainedRegularFile, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import {
  findEnclosingGitRoot,
  openVerifyCacheKey,
  pathIsInsideOrEqual,
  readVerifyCacheKey,
} from "../src/verify/safe-cache-io.ts";
import { parseWasmFeaturesFlags, type WasmFeatureSet } from "../src/wasm/types.ts";
import { ROOT } from "../test/harness.ts";

export const CATALOG_VERIFY_SHARD_SCHEMA = "zerolang-catalog-verify-shard-v1";
export const CATALOG_VERIFY_CACHE_SCHEMA = "zerolang-catalog-verify-cache-v1";
const CACHE_FILENAME = "catalog-verify-shard-cache-v1.json";

const VERIFIER_FINGERPRINT_DIRS: readonly string[] = [
  "src/arch",
  "src/arm64/emu",
  "src/catalog",
  "src/host",
  "src/verify",
  "src/wasm",
  "src/xplat",
  "native",
];

export type CatalogVerifyTarget = {
  readonly bundleId: string;
  readonly id: string;
  readonly version: string;
  readonly bundleDir: string;
};

export type CatalogVerifyOutcome = {
  readonly bundleId: string;
  readonly ok: boolean;
  readonly cached: boolean;
  readonly bundleDigest: string | null;
  readonly elapsedMs: number;
  readonly code: string | null;
  readonly message: string | null;
};

export type CatalogVerifyShardReport = {
  readonly schema: typeof CATALOG_VERIFY_SHARD_SCHEMA;
  readonly ok: boolean;
  readonly shard: number;
  readonly shards: number;
  readonly totalBundles: number;
  readonly shardBundles: number;
  readonly verified: number;
  readonly cached: number;
  readonly failed: number;
  readonly runCases: boolean;
  readonly verifierFingerprint: string;
  readonly elapsedMs: number;
  readonly selectionPaths: readonly string[] | null;
  readonly selectedBundles: number | null;
  readonly unmatchedPaths: readonly string[];
  readonly results: readonly CatalogVerifyOutcome[];
};

export type CatalogVerifyReconcileReport = {
  readonly schema: typeof CATALOG_VERIFY_SHARD_SCHEMA;
  readonly ok: boolean;
  readonly shards: number;
  readonly totalBundles: number;
  readonly shardCounts: readonly number[];
  readonly duplicateIds: readonly string[];
  readonly missingIds: readonly string[];
  readonly emptyShards: readonly number[];
  readonly forbiddenTopDirs?: readonly string[];
  readonly forbiddenAreaArchDirs?: readonly string[];
  readonly forbiddenAarch64Dirs?: readonly string[];
};

function collectSourceFiles(dir: string, out: string[]): void {
  if (!existsSync(dir)) return;
  const entries = readdirSync(dir).sort();
  for (let i = 0; i < entries.length; i++) {
    const name = entries[i]!;
    if (name.startsWith(".")) continue;
    const full = join(dir, name);
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(full);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (st.isFile() && (name.endsWith(".ts") || name.endsWith(".c") || name.endsWith(".h"))) {
      out.push(full);
    }
  }
}

/**
 * Computes a deterministic SHA-256 fingerprint over the verifier, host runner, emulator,
 * and native guest-exec source trees so any edit invalidates cached verdicts.
 */
export function computeVerifierTreeFingerprint(repoRoot: string = ROOT): string {
  const files: string[] = [];
  for (let i = 0; i < VERIFIER_FINGERPRINT_DIRS.length; i++) {
    collectSourceFiles(join(repoRoot, VERIFIER_FINGERPRINT_DIRS[i]!), files);
  }
  files.sort();
  const h = createHash("sha256");
  for (let i = 0; i < files.length; i++) {
    const full = files[i]!;
    const rel = relative(repoRoot, full).split(sep).join("/");
    h.update(rel);
    h.update("\0");
    h.update(readFileSync(full));
    h.update("\0");
  }
  return "sha256:" + h.digest("hex");
}

/** Discovers all sealed catalog bundles sorted deterministically by canonical `<domain>/<name>@<ver>`. */
export function discoverCatalogBundles(catalogDir: string): CatalogVerifyTarget[] {
  const absCat = resolve(catalogDir);
  if (!existsSync(absCat)) return [];
  const discovered = discoverCatalogBundleDirs(absCat);
  const targets: CatalogVerifyTarget[] = [];
  for (let i = 0; i < discovered.length; i++) {
    const item = discovered[i]!;
    const bdir = item.absDir;
    const at = item.bundleName.indexOf("@");
    if (at <= 0 || at === item.bundleName.length - 1) continue;
    const fallbackName = item.bundleName.slice(0, at);
    const fallbackVersion = item.bundleName.slice(at + 1);
    let id = `${item.area}/${fallbackName}`;
    let version = fallbackVersion;
    try {
      const v3Ctx = resolveV3BundleContext(bdir);
      if (v3Ctx !== null) {
        const rootReal = realpathSync(v3Ctx.bundleRoot);
        const mLoaded = readContainedRegularFile(rootReal, v3Ctx.manifestPath, MAX_JSON_CHARS);
        if (mLoaded.ok) {
          const mParsed = parseJson(mLoaded.data.toString("utf8"));
          if (mParsed.ok) {
            const mObj = asObj(mParsed.value);
            const mver = mObj !== null ? asString(objGet(mObj, "version")) : null;
            const arches = mObj !== null ? asObj(objGet(mObj, "arches")) : null;
            const archEntry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
            const mid = archEntry !== null ? asString(objGet(archEntry, "id")) : null;
            if (mid !== null && mid.length > 0) id = mid;
            if (mver !== null && mver.length > 0) version = mver;
          }
        }
      } else {
        const bdirReal = realpathSync(bdir);
        const mLoaded = readContainedRegularFile(bdirReal, join(bdir, "manifest.json"), MAX_JSON_CHARS);
        if (mLoaded.ok) {
          const mParsed = parseJson(mLoaded.data.toString("utf8"));
          if (mParsed.ok) {
            const mObj = asObj(mParsed.value);
            if (mObj !== null) {
              const mid = asString(objGet(mObj, "id"));
              const mver = asString(objGet(mObj, "version"));
              if (mid !== null && mid.length > 0) id = mid;
              if (mver !== null && mver.length > 0) version = mver;
            }
          }
        }
      }
    } catch {
      // Keep fallback id/version so validateBundleDir surfaces the manifest error.
    }
    targets.push({
      bundleId: `${id}@${version}`,
      id,
      version,
      bundleDir: bdir,
    });
  }
  targets.sort((a, b) => (a.bundleId < b.bundleId ? -1 : a.bundleId > b.bundleId ? 1 : 0));
  return targets;
}

/** Deterministically selects the 1-based `shard` out of `shards` via round-robin over sorted bundle IDs. */
export function selectBundleShard(
  all: readonly CatalogVerifyTarget[],
  shard: number,
  shards: number,
): CatalogVerifyTarget[] {
  const out: CatalogVerifyTarget[] = [];
  for (let i = 0; i < all.length; i++) {
    if ((i % shards) + 1 === shard) {
      out.push(all[i]!);
    }
  }
  return out;
}

function normalizeRepoRelative(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "");
}

function pathIsInsideDir(dirRel: string, pathRel: string): boolean {
  return pathRel === dirRel || pathRel.startsWith(dirRel + "/");
}

/**
 * The directory a bundle is owned by: a v3 bundle lives at `<area>/<name>@<ver>/<arch>/`,
 * so a change anywhere in the versioned bundle belongs to every arch bundle under it.
 */
function bundleOwnershipDir(bundleDir: string): string {
  let dir = resolve(bundleDir);
  for (let depth = 0; depth < 3; depth++) {
    if (basename(dir).includes("@")) return dir;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return resolve(bundleDir);
}

/**
 * Selects every bundle that contains at least one of `paths` (repo-relative), in the same
 * canonical order as `discoverCatalogBundles`. Paths that fall inside the catalog but outside
 * every bundle (for example `catalog/yanked.json`) are reported back, never silently dropped.
 */
export function selectChangedBundles(
  all: readonly CatalogVerifyTarget[],
  paths: readonly string[],
  repoRoot: string = ROOT,
): { readonly selected: CatalogVerifyTarget[]; readonly unmatched: string[] } {
  const bundleDirs = all.map((t) => normalizeRepoRelative(relative(resolve(repoRoot), bundleOwnershipDir(t.bundleDir))));
  const selected: CatalogVerifyTarget[] = [];
  const chosen = new Set<string>();
  const unmatched: string[] = [];
  for (let i = 0; i < paths.length; i++) {
    const pathRel = normalizeRepoRelative(paths[i]!.trim());
    if (pathRel.length === 0) continue;
    let hit = false;
    for (let b = 0; b < all.length; b++) {
      if (!pathIsInsideDir(bundleDirs[b]!, pathRel)) continue;
      hit = true;
      const target = all[b]!;
      if (!chosen.has(target.bundleId)) {
        chosen.add(target.bundleId);
        selected.push(target);
      }
    }
    if (!hit) unmatched.push(pathRel);
  }
  selected.sort((a, b) => (a.bundleId < b.bundleId ? -1 : a.bundleId > b.bundleId ? 1 : 0));
  return { selected, unmatched };
}

/** Verifies disjoint full coverage across all shards with zero omissions, duplicates, or empty shards. */
export function reconcileBundleShards(
  all: readonly CatalogVerifyTarget[],
  shards: number,
  forbiddenTopDirs: readonly string[] = [],
  forbiddenAreaArchDirs: readonly string[] = [],
  forbiddenAarch64Dirs: readonly string[] = [],
): CatalogVerifyReconcileReport {
  const seen = new Set<string>();
  const duplicateIds: string[] = [];
  const shardCounts: number[] = [];
  const emptyShards: number[] = [];
  for (let s = 1; s <= shards; s++) {
    const items = selectBundleShard(all, s, shards);
    shardCounts.push(items.length);
    if (items.length === 0) emptyShards.push(s);
    for (let i = 0; i < items.length; i++) {
      const id = items[i]!.bundleId;
      if (seen.has(id)) duplicateIds.push(id);
      else seen.add(id);
    }
  }
  const missingIds: string[] = [];
  for (let i = 0; i < all.length; i++) {
    const id = all[i]!.bundleId;
    if (!seen.has(id)) missingIds.push(id);
  }
  const ok =
    all.length > 0 &&
    duplicateIds.length === 0 &&
    missingIds.length === 0 &&
    emptyShards.length === 0 &&
    forbiddenTopDirs.length === 0 &&
    forbiddenAreaArchDirs.length === 0 &&
    forbiddenAarch64Dirs.length === 0;
  return {
    schema: CATALOG_VERIFY_SHARD_SCHEMA,
    ok,
    shards,
    totalBundles: all.length,
    shardCounts,
    duplicateIds,
    missingIds,
    emptyShards,
    forbiddenTopDirs,
    forbiddenAreaArchDirs,
    forbiddenAarch64Dirs,
  };
}

function cacheEntryKey(
  verifierFingerprint: string,
  runCases: boolean,
  bundleId: string,
  bundleDigest: string,
  testsDigest: string | null,
): string {
  return createHash("sha256")
    .update(verifierFingerprint)
    .update("\0")
    .update(runCases ? "cases:1" : "cases:0")
    .update("\0")
    .update(bundleId)
    .update("\0")
    .update(bundleDigest)
    .update("\0")
    .update(testsDigest ?? "")
    .digest("hex");
}

function buildBlockedCacheRoots(repoRoot: string, catalogDir: string): string[] {
  const roots: string[] = [];
  const pushUnique = (p: string | null): void => {
    if (p === null || p.length === 0) return;
    const abs = resolve(p);
    if (roots.indexOf(abs) < 0) roots.push(abs);
  };
  pushUnique(repoRoot);
  pushUnique(catalogDir);
  pushUnique(findEnclosingGitRoot(repoRoot));
  pushUnique(findEnclosingGitRoot(catalogDir));
  return roots;
}

function isCachePathBlocked(candidate: string, blockedRoots: readonly string[]): boolean {
  for (let i = 0; i < blockedRoots.length; i++) {
    if (pathIsInsideOrEqual(candidate, blockedRoots[i]!)) {
      return true;
    }
  }
  const gitRoot = findEnclosingGitRoot(candidate);
  if (gitRoot !== null && pathIsInsideOrEqual(candidate, gitRoot)) {
    return true;
  }
  return false;
}

function computeCacheMac(hmacKey: string, verifierFingerprint: string, sortedKeys: readonly string[]): string {
  const h = createHmac("sha256", hmacKey);
  h.update(CATALOG_VERIFY_CACHE_SCHEMA);
  h.update("\0");
  h.update(verifierFingerprint);
  h.update("\0");
  for (let i = 0; i < sortedKeys.length; i++) {
    h.update(sortedKeys[i]!);
    h.update("\n");
  }
  return h.digest("hex");
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length !== 64) return false;
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function loadDigestCache(
  cacheFile: string,
  expectedFingerprint: string,
  blockedRoots: readonly string[],
  keyPathOverride?: string,
): Set<string> {
  const keys = new Set<string>();
  if (isCachePathBlocked(cacheFile, blockedRoots)) return keys;
  if (!existsSync(cacheFile)) return keys;
  try {
    const st = lstatSync(cacheFile);
    if (st.isSymbolicLink() || !st.isFile()) return keys;
    const hmacKey = readVerifyCacheKey(blockedRoots, keyPathOverride);
    if (hmacKey === null) return keys;
    const parsed = parseJson(readFileSync(cacheFile, "utf8"));
    if (!parsed.ok) return keys;
    const root = asObj(parsed.value);
    if (root === null) return keys;
    if (asString(objGet(root, "schema")) !== CATALOG_VERIFY_CACHE_SCHEMA) return keys;
    if (asString(objGet(root, "verifier_fingerprint")) !== expectedFingerprint) return keys;
    const claimedMac = asString(objGet(root, "hmac"));
    if (claimedMac === null || !/^[0-9a-f]{64}$/.test(claimedMac)) return keys;
    const rawEntries = asArr(objGet(root, "verified_keys"));
    if (rawEntries === null) return keys;
    const parsedKeys: string[] = [];
    for (let i = 0; i < rawEntries.length; i++) {
      const k = asString(rawEntries[i]!);
      if (k === null || !/^[0-9a-f]{64}$/.test(k)) return new Set<string>();
      parsedKeys.push(k);
    }
    const sortedKeys = parsedKeys.slice().sort();
    const expectedMac = computeCacheMac(hmacKey, expectedFingerprint, sortedKeys);
    if (!constantTimeHexEqual(expectedMac, claimedMac)) {
      return new Set<string>();
    }
    for (let i = 0; i < sortedKeys.length; i++) {
      keys.add(sortedKeys[i]!);
    }
  } catch {
    return new Set<string>();
  }
  return keys;
}

function saveDigestCache(
  cacheFile: string,
  verifierFingerprint: string,
  keys: ReadonlySet<string>,
  blockedRoots: readonly string[],
  keyPathOverride?: string,
): void {
  if (isCachePathBlocked(cacheFile, blockedRoots)) return;
  const dir = dirname(cacheFile);
  if (isCachePathBlocked(dir, blockedRoots)) return;
  const hmacKey = openVerifyCacheKey(blockedRoots, keyPathOverride);
  if (hmacKey === null) return;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (existsSync(cacheFile) && lstatSync(cacheFile).isSymbolicLink()) return;
  const sorted = Array.from(keys).sort();
  const mac = computeCacheMac(hmacKey, verifierFingerprint, sorted);
  const body = JSON.stringify(
    {
      schema: CATALOG_VERIFY_CACHE_SCHEMA,
      verifier_fingerprint: verifierFingerprint,
      hmac: mac,
      verified_keys: sorted,
    },
    null,
    2,
  ) + "\n";
  const tmpFile = `${cacheFile}.${String(process.pid)}.tmp`;
  writeFileSync(tmpFile, body, { encoding: "utf8", mode: 0o600 });
  renameSync(tmpFile, cacheFile);
}

export type RunCatalogVerifyShardOptions = {
  readonly shard: number;
  readonly shards: number;
  readonly catalogDir?: string;
  readonly repoRoot?: string;
  readonly cacheDir?: string | null;
  readonly cacheKeyPath?: string;
  readonly noCache?: boolean;
  readonly runCases?: boolean;
  readonly verifierFingerprintOverride?: string;
  /** Restricts verification to the bundles containing one of these repo-relative paths. */
  readonly pathsFrom?: readonly string[] | null;
};

/** Executes one shard of catalog verification in-process with fail-closed seal re-validation. */
export function runCatalogVerifyShard(opts: RunCatalogVerifyShardOptions): CatalogVerifyShardReport {
  const started = Date.now();
  const repoRoot = opts.repoRoot ?? ROOT;
  const catalogDir = opts.catalogDir ?? join(repoRoot, "catalog");
  const runCases = opts.runCases ?? true;
  const verifierFingerprint =
    opts.verifierFingerprintOverride ?? computeVerifierTreeFingerprint(repoRoot);

  const all = discoverCatalogBundles(catalogDir);
  const selection =
    opts.pathsFrom === undefined || opts.pathsFrom === null
      ? null
      : selectChangedBundles(all, opts.pathsFrom, repoRoot);
  const items = selectBundleShard(selection !== null ? selection.selected : all, opts.shard, opts.shards);

  const blockedRoots = buildBlockedCacheRoots(repoRoot, catalogDir);
  const requestedCacheDir =
    opts.noCache !== true && opts.cacheDir !== undefined && opts.cacheDir !== null && opts.cacheDir.length > 0
      ? resolve(opts.cacheDir)
      : null;
  const useCache = requestedCacheDir !== null && !isCachePathBlocked(requestedCacheDir, blockedRoots);
  const cacheFile = useCache ? join(requestedCacheDir, CACHE_FILENAME) : null;
  const cacheKeys =
    cacheFile !== null
      ? loadDigestCache(cacheFile, verifierFingerprint, blockedRoots, opts.cacheKeyPath)
      : new Set<string>();
  let cacheDirty = false;

  const results: CatalogVerifyOutcome[] = [];
  let verified = 0;
  let cached = 0;
  let failed = 0;

  for (let i = 0; i < items.length; i++) {
    const item = items[i]!;
    const itemStart = Date.now();
    // Always re-validate the bundle seal before consulting the digest cache!
    const sealed = validateBundleDir(item.bundleDir);
    if (!sealed.ok) {
      const firstErr = sealed.errors[0];
      failed += 1;
      results.push({
        bundleId: item.bundleId,
        ok: false,
        cached: false,
        bundleDigest: null,
        elapsedMs: Date.now() - itemStart,
        code: "bundle-invalid",
        message: firstErr !== undefined ? `${firstErr.path}: ${firstErr.message}` : "bundle validation failed",
      });
      continue;
    }

    const bundleDigest = sealed.bundleDigest;
    let testsDigest: string | null = null;
    const v3Ctx = resolveV3BundleContext(item.bundleDir);
    const rawMan = parseJson(
      readFileSync(v3Ctx !== null ? v3Ctx.manifestPath : join(item.bundleDir, "manifest.json"), "utf8"),
    );
    if (rawMan.ok) {
      const mObj = asObj(rawMan.value);
      if (mObj !== null) {
        if (v3Ctx !== null) {
          const arches = asObj(objGet(mObj, "arches"));
          const archEntry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
          if (archEntry !== null) testsDigest = asString(objGet(archEntry, "tests_digest"));
        } else {
          testsDigest = asString(objGet(mObj, "tests_digest"));
        }
      }
    }
    if (bundleDigest === null) {
      failed += 1;
      results.push({
        bundleId: item.bundleId,
        ok: false,
        cached: false,
        bundleDigest: null,
        elapsedMs: Date.now() - itemStart,
        code: "bundle-invalid",
        message: "validated bundle missing bundle_digest",
      });
      continue;
    }
    const key = cacheEntryKey(verifierFingerprint, runCases, item.bundleId, bundleDigest, testsDigest);

    if (useCache && cacheKeys.has(key)) {
      verified += 1;
      cached += 1;
      results.push({
        bundleId: item.bundleId,
        ok: true,
        cached: true,
        bundleDigest,
        elapsedMs: Date.now() - itemStart,
        code: null,
        message: null,
      });
      continue;
    }

    let declaredWasmFeatures: WasmFeatureSet | undefined = undefined;
    const rawContract = readBundleContractJson(item.bundleDir);
    if (rawContract.ok) {
      const cObj = asObj(rawContract.value);
      const wfArr = cObj !== null ? asArr(objGet(cObj, "wasm_features")) : null;
      if (wfArr !== null && wfArr.length > 0) {
        const names: string[] = [];
        for (let wi = 0; wi < wfArr.length; wi++) {
          const s = asString(wfArr[wi]!);
          if (s !== null) names.push(s);
        }
        const parsedWf = parseWasmFeaturesFlags(names);
        if (parsedWf.ok) declaredWasmFeatures = parsedWf.features;
      }
    }

    const report = verifyCatalogBundle(item.bundleDir, runCases, declaredWasmFeatures);
    if (report.ok) {
      verified += 1;
      if (useCache && !cacheKeys.has(key)) {
        cacheKeys.add(key);
        cacheDirty = true;
      }
      results.push({
        bundleId: item.bundleId,
        ok: true,
        cached: false,
        bundleDigest,
        elapsedMs: Date.now() - itemStart,
        code: null,
        message: null,
      });
    } else {
      failed += 1;
      results.push({
        bundleId: item.bundleId,
        ok: false,
        cached: false,
        bundleDigest,
        elapsedMs: Date.now() - itemStart,
        code: report.code,
        message: report.message,
      });
    }
  }

  if (cacheFile !== null && cacheDirty) {
    saveDigestCache(cacheFile, verifierFingerprint, cacheKeys, blockedRoots, opts.cacheKeyPath);
  }

  return {
    schema: CATALOG_VERIFY_SHARD_SCHEMA,
    // A paths-from run verifies only what the change touched, so an empty selection is a
    // pass: there is nothing in the catalog to re-verify for this change.
    ok: failed === 0 && (selection !== null || items.length > 0),
    shard: opts.shard,
    shards: opts.shards,
    totalBundles: all.length,
    shardBundles: items.length,
    verified,
    cached,
    failed,
    runCases,
    verifierFingerprint,
    elapsedMs: Date.now() - started,
    selectionPaths: selection !== null ? opts.pathsFrom ?? [] : null,
    selectedBundles: selection !== null ? selection.selected.length : null,
    unmatchedPaths: selection !== null ? selection.unmatched : [],
    results,
  };
}

function parseWholePositive(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.length === 0) return fallback;
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(`${name} must be a positive integer (got "${raw}")`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw new Error(`${name} must be >= 1 (got "${raw}")`);
  }
  return n;
}

/**
 * Reads a newline-separated path list. A missing file is an error rather than an empty
 * selection: silently verifying nothing would report a pass for a broken workflow.
 */
function readPathsFile(path: string | undefined): readonly string[] | null {
  if (path === undefined || path.length === 0) return null;
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    throw new Error(`--paths-from ${path}: ${err instanceof Error ? err.message : String(err)}`);
  }
  return assertSafePaths(text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0), "--paths-from");
}

/**
 * Reads the JSON array the CI classification publishes. JSON escapes every control character,
 * so this is the form that may carry paths a pull request controls; a path that still holds one
 * after decoding is refused rather than verified.
 */
function readPathsJson(path: string | undefined): readonly string[] | null {
  if (path === undefined || path.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    throw new Error(`--paths-json ${path}: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!Array.isArray(parsed)) throw new Error(`--paths-json ${path}: expected a JSON array of paths`);
  const paths: string[] = [];
  for (let i = 0; i < parsed.length; i++) {
    const value: unknown = parsed[i];
    if (typeof value !== "string") throw new Error(`--paths-json ${path}: entry ${String(i)} is not a string`);
    if (value.length > 0) paths.push(value);
  }
  return assertSafePaths(paths, "--paths-json");
}

function assertSafePaths(paths: readonly string[], source: string): readonly string[] {
  for (let i = 0; i < paths.length; i++) {
    // Control characters (newline, carriage return, NUL, escape, ...) have no business in a
    // repository path; a path that carries one is refused rather than passed to git or a log.
    if (/[\u0000-\u001f\u007f]/.test(paths[i]!)) {
      throw new Error(`${source}: refusing a path with a control character`);
    }
  }
  return paths;
}

function runCli(argv: readonly string[]): number {
  const flag = (name: string): string | undefined => {
    const idx = argv.indexOf(name);
    if (idx < 0 || idx + 1 >= argv.length) return undefined;
    return argv[idx + 1];
  };
  const has = (name: string): boolean => argv.indexOf(name) >= 0;

  if (has("--help") || has("-h")) {
    process.stdout.write(
      "Usage: node scripts/catalog-verify-shard.ts [--shard N] [--shards M] [--list] [--reconcile] [--cache-dir DIR] [--no-cache] [--static-only] [--json] [--catalog-dir DIR] [--paths-from FILE] [--paths-json FILE]\n",
    );
    return 0;
  }

  let shard: number;
  let shards: number;
  try {
    shard = parseWholePositive(flag("--shard") ?? process.env["CATALOG_VERIFY_SHARD"], 1, "shard");
    shards = parseWholePositive(flag("--shards") ?? process.env["CATALOG_VERIFY_SHARDS"], 1, "shards");
  } catch (err) {
    process.stderr.write((err instanceof Error ? err.message : String(err)) + "\n");
    return 2;
  }
  if (shard > shards) {
    process.stderr.write(`shard (${String(shard)}) must be <= shards (${String(shards)})\n`);
    return 2;
  }

  const catalogDir = flag("--catalog-dir") ?? join(ROOT, "catalog");
  const jsonOut = has("--json");

  if (has("--reconcile")) {
    const all = discoverCatalogBundles(catalogDir);
    const forbiddenTopDirs = findForbiddenCatalogTopDirs(catalogDir);
    const forbiddenAreaArchDirs = findForbiddenCatalogAreaArchDirs(catalogDir);
    const forbiddenAarch64Dirs = findForbiddenCatalogAarch64Dirs(catalogDir);
    const rec = reconcileBundleShards(all, shards, forbiddenTopDirs, forbiddenAreaArchDirs, forbiddenAarch64Dirs);
    if (jsonOut) {
      process.stdout.write(JSON.stringify(rec) + "\n");
    } else {
      process.stdout.write(
        `catalog-verify-shard reconcile: ok=${String(rec.ok)} total=${String(rec.totalBundles)} shards=${String(rec.shards)} counts=[${rec.shardCounts.join(",")}]` +
          (forbiddenTopDirs.length > 0 ? ` forbiddenTopDirs=[${forbiddenTopDirs.join(",")}]` : "") +
          (forbiddenAreaArchDirs.length > 0 ? ` forbiddenAreaArchDirs=[${forbiddenAreaArchDirs.join(",")}]` : "") +
          (forbiddenAarch64Dirs.length > 0 ? ` forbiddenAarch64Dirs=[${forbiddenAarch64Dirs.join(",")}]` : "") +
          "\n",
      );
    }
    return rec.ok ? 0 : 1;
  }

  if (has("--list")) {
    const all = discoverCatalogBundles(catalogDir);
    const items = selectBundleShard(all, shard, shards);
    if (jsonOut) {
      process.stdout.write(
        JSON.stringify({
          schema: CATALOG_VERIFY_SHARD_SCHEMA,
          shard,
          shards,
          totalBundles: all.length,
          shardBundles: items.length,
          bundles: items.map((x) => x.bundleId),
        }) + "\n",
      );
    } else {
      for (const x of items) process.stdout.write(x.bundleId + "\n");
    }
    return items.length > 0 ? 0 : 1;
  }

  let report: CatalogVerifyShardReport;
  try {
    report = runCatalogVerifyShard({
      shard,
      shards,
      catalogDir,
      cacheDir: flag("--cache-dir") ?? null,
      noCache: has("--no-cache"),
      runCases: !has("--static-only"),
      pathsFrom: readPathsJson(flag("--paths-json")) ?? readPathsFile(flag("--paths-from")),
    });
  } catch (err) {
    process.stderr.write((err instanceof Error ? err.message : String(err)) + "\n");
    return 2;
  }

  if (jsonOut) {
    process.stdout.write(JSON.stringify(report) + "\n");
  } else {
    process.stdout.write(
      `catalog-verify-shard ${String(report.shard)}/${String(report.shards)}: ` +
        `verified=${String(report.verified)} cached=${String(report.cached)} failed=${String(report.failed)} ` +
        `total=${String(report.totalBundles)}` +
        (report.selectedBundles !== null
          ? ` selected=${String(report.selectedBundles)}/${String(report.selectionPaths?.length ?? 0)} paths`
          : "") +
        ` (${String(report.elapsedMs)} ms)\n`,
    );
    if (report.selectedBundles === 0) {
      process.stdout.write("no catalog bundle is touched by the given paths; nothing to verify\n");
    }
    for (let i = 0; i < report.unmatchedPaths.length; i++) {
      process.stdout.write(
        `note: ${report.unmatchedPaths[i]!} is not inside any catalog bundle; the full catalog gate covers it on push to main\n`,
      );
    }
    for (const r of report.results) {
      if (!r.ok) {
        process.stderr.write(`FAIL ${r.bundleId}: ${r.code ?? "error"} — ${r.message ?? ""}\n`);
      }
    }
  }
  return report.ok ? 0 : 1;
}

const THIS_FILE = fileURLToPath(import.meta.url);
if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(THIS_FILE)) {
  process.exit(runCli(process.argv.slice(2)));
}
