/**
 * Obligation-ID sharded live proof runner for verified catalog bundles (`catalog/`).
 *
 * Discovers every catalog bundle carrying `spec.json` deterministically by canonical
 * obligation ID (`<domain>/<name>@<version>:<target>`), validates bundle seals before
 * proving, partitions obligations disjointly across shards, and fails closed on missing
 * Z3 (`ZERO_REQUIRE_Z3=1`), empty shards, solver timeouts, or any non-`PROVED` verdict.
 *
 * Usage:
 *   node scripts/catalog-prove-shard.ts [--shard N] [--shards M] [--list] [--reconcile]
 *     [--rlimit N] [--timeout-ms N] [--no-cache] [--known-failing FILE] [--json]
 *     [--catalog-dir DIR]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { MAX_JSON_CHARS, asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson, type JsonObject } from "../src/catalog/json.ts";
import { discoverCatalogBundleDirs, resolveBundleFileOnDisk, resolveV3BundleContext } from "../src/catalog/layout.ts";
import { readContainedRegularFile, resolveSealedRoutinePaths, resolveSealedWasmRoutinePaths, validateBundleDir } from "../src/catalog/validate.ts";
import { MAX_SOLVER_RLIMIT, MAX_SOLVER_TIMEOUT_MS } from "../src/experimental/prove/solver.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { isWasmTarget } from "../src/wasm/targets.ts";
import { ROOT } from "../test/harness.ts";

export const CATALOG_PROVE_SHARD_SCHEMA = "zerolang-catalog-prove-shard-v1";
export const CATALOG_PROVE_KNOWN_FAILING_SCHEMA = "zerolang-catalog-prove-known-failing-v1";
export const DEFAULT_CATALOG_PROVE_TIMEOUT_MS = 60_000;
export const DEFAULT_RETRY_RLIMIT_MULTIPLIER = 4;
export const DEFAULT_MAX_RETRIES = 2;

export type KnownFailingAllowedVerdict = "UNKNOWN" | "TIMEOUT";

export type KnownFailingEntry = {
  readonly id: string;
  readonly allowedVerdict: KnownFailingAllowedVerdict;
  readonly codeSha256: string;
  readonly specSha256: string;
  readonly reason: string;
};

export type KnownFailingLedger = {
  readonly schema: typeof CATALOG_PROVE_KNOWN_FAILING_SCHEMA;
  readonly entries: readonly KnownFailingEntry[];
};

export type CatalogInventoryReconcileResult =
  | {
      readonly ok: true;
      readonly diskSpecFiles: number;
      readonly manifestSpecEntries: number;
      readonly discoveredObligations: number;
    }
  | { readonly ok: false; readonly message: string };

export type CatalogProofObligation = {
  readonly obligationId: string;
  readonly bundleId: string;
  readonly version: string;
  readonly bundleDir: string;
  readonly target: string;
  readonly proveTarget: string;
  readonly profile: string;
  readonly codeHexRel: string;
  readonly specRel: string;
  readonly contractRel: string;
  readonly hintsRel: string | null;
  readonly wasmExport: string | null;
  readonly extraProveArgs: readonly string[];
};

export type CatalogObligationOutcome = {
  readonly obligationId: string;
  readonly target: string;
  readonly ok: boolean;
  readonly verdict: string;
  readonly elapsedMs: number;
  readonly message: string | null;
  readonly codeSha256?: string;
  readonly specSha256?: string;
  readonly attempts?: number;
  readonly seedsTried?: readonly number[];
  readonly retriedWithRlimit?: number;
};

export type CatalogProveShardReport = {
  readonly schema: typeof CATALOG_PROVE_SHARD_SCHEMA;
  readonly ok: boolean;
  readonly shard: number;
  readonly shards: number;
  readonly totalObligations: number;
  readonly shardObligations: number;
  readonly proved: number;
  readonly failed: number;
  readonly knownFailed?: number;
  readonly unexpectedFailed?: number;
  readonly unexpectedlyProved?: readonly string[];
  readonly elapsedMs: number;
  readonly results: readonly CatalogObligationOutcome[];
};

function toProveTarget(contractTarget: string): string {
  if (contractTarget === "linux-x86_64" || contractTarget === "linux-aarch64") {
    return contractTarget;
  }
  if (contractTarget === "wasm32-core-threads" || contractTarget === "wasm32-browser-threads") {
    return "wasm32-threads";
  }
  if (contractTarget === "wasm64-core-threads" || contractTarget === "wasm64-browser-threads") {
    return "wasm64-threads";
  }
  if (contractTarget.startsWith("wasm64")) {
    return "wasm64";
  }
  if (contractTarget.startsWith("wasm32")) {
    return "wasm32";
  }
  return contractTarget;
}

function findProofHintsRel(bundleDir: string, target: string): string | null {
  const archDir =
    target === "linux-aarch64"
      ? "aarch64"
      : target.startsWith("wasm64")
        ? "wasm64"
        : target.startsWith("wasm32")
          ? "wasm32"
          : "x86_64";
  const candidates = [
    "proof.json",
    join("proof", archDir, "proof.json"),
    join(archDir, "proof.json"),
  ];
  for (let i = 0; i < candidates.length; i++) {
    const rel = candidates[i] as string;
    if (existsSync(join(bundleDir, rel))) {
      return rel.split(sep).join("/");
    }
  }
  return null;
}

/**
 * Discovers every catalog bundle carrying `spec.json` in deterministic obligation-ID order.
 * Fails closed (throws) if a `spec.json` bundle has a broken manifest seal or invalid contract.
 */
export function discoverCatalogProofObligations(
  catalogDir: string = join(ROOT, "catalog"),
  repoRoot: string = ROOT,
): CatalogProofObligation[] {
  const absCat = resolve(catalogDir);
  if (!existsSync(absCat)) {
    throw new Error(`catalog directory does not exist: ${absCat}`);
  }
  const discovered = discoverCatalogBundleDirs(absCat);
  const out: CatalogProofObligation[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < discovered.length; i++) {
    const item = discovered[i]!;
    const domain = item.area;
    const entry = item.bundleName;
    const atIdx = entry.indexOf("@");
    if (atIdx <= 0) continue;
    const bdir = item.absDir;
    const v3Ctx = resolveV3BundleContext(bdir);
    let mRootReal: string;
    const mPath = v3Ctx !== null ? v3Ctx.manifestPath : join(bdir, "manifest.json");
    try {
      mRootReal = realpathSync(v3Ctx !== null ? v3Ctx.bundleRoot : bdir);
    } catch (err) {
      throw new Error(`bundle ${item.relDir} failed validation: ${(err as Error).message}`);
    }
    const mLoaded = readContainedRegularFile(mRootReal, mPath, MAX_JSON_CHARS);
    if (!mLoaded.ok) {
      throw new Error(`bundle ${item.relDir} failed validation: manifest.json: ${mLoaded.message}`);
    }
    const mParsed = parseJson(mLoaded.data.toString("utf8"));
    let cObj: ReturnType<typeof asObj> = null;
    let manifestDeclaresSpec = false;
    if (mParsed.ok) {
      const mObj = asObj(mParsed.value);
      if (v3Ctx !== null && mObj !== null) {
        const arches = asObj(objGet(mObj, "arches"));
        const archEntry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
        const filesObj = archEntry !== null ? asObj(objGet(archEntry, "files")) : null;
        if (
          filesObj !== null &&
          filesObj.keys.indexOf("spec.json") < 0 &&
          filesObj.keys.indexOf(`${v3Ctx.archKey}/spec.json`) < 0
        ) {
          continue;
        }
        if (filesObj !== null) manifestDeclaresSpec = true;
        cObj = archEntry !== null ? asObj(objGet(archEntry, "contract")) : null;
      } else {
        const filesObj = mObj !== null ? asObj(objGet(mObj, "files")) : null;
        if (filesObj !== null && filesObj.keys.indexOf("spec.json") < 0) continue;
        if (filesObj !== null) manifestDeclaresSpec = true;
      }
    }
    const resolvedSpec = resolveBundleFileOnDisk(bdir, "spec.json");
    if (resolvedSpec === null) {
      if (manifestDeclaresSpec) {
        throw new Error(`bundle ${item.relDir} failed validation: manifest declares spec.json, but file is missing on disk`);
      }
      continue;
    }

    const sealed = validateBundleDir(bdir);
    if (!sealed.ok) {
      throw new Error(`bundle ${item.relDir} failed validation: ${sealed.errors.map((e) => e.message).join("; ")}`);
    }

    if (v3Ctx === null) {
      const contractPath = join(bdir, "contract.json");
      const cLoaded = readContainedRegularFile(mRootReal, contractPath, MAX_JSON_CHARS);
      if (!cLoaded.ok) {
        throw new Error(`bundle ${item.relDir} has unreadable contract.json: ${cLoaded.message}`);
      }
      const parsed = parseJson(cLoaded.data.toString("utf8"));
      if (!parsed.ok) {
        throw new Error(`bundle ${item.relDir} has unreadable contract.json`);
      }
      cObj = asObj(parsed.value);
    }
    if (cObj === null) {
      throw new Error(`bundle ${item.relDir} contract is not a JSON object`);
    }
    const bundleId = asString(objGet(cObj, "id")) ?? `${domain}/${entry.slice(0, atIdx)}`;
    const version = asString(objGet(cObj, "version")) ?? entry.slice(atIdx + 1);
    const target = asString(objGet(cObj, "target"));
    const profile = asString(objGet(cObj, "isa_profile"));
    if (target === null || profile === null) {
      throw new Error(`bundle ${item.relDir} contract.json missing target or isa_profile`);
    }

    let codeHexRel: string;
    let wasmExport: string | null = null;
    const extraProveArgs: string[] = [];

    if (isWasmTarget(target)) {
      const wPaths = resolveSealedWasmRoutinePaths(bdir);
      if (!wPaths.ok) {
        throw new Error(`bundle ${item.relDir}: ${wPaths.message}`);
      }
      codeHexRel = wPaths.codeHexRelPath;
      wasmExport = asString(objGet(cObj, "export"));
      if (wasmExport === null || wasmExport.length === 0) {
        throw new Error(`wasm bundle ${item.relDir} contract.json missing export name`);
      }
      const workerOnly = asBool(objGet(cObj, "worker_only")) === true;
      if (target.endsWith("-threads")) {
        extraProveArgs.push("--concurrency-model", "interference-havoc");
        extraProveArgs.push("--blocking-context", workerOnly ? "worker" : "main");
      }
    } else {
      const nPaths = resolveSealedRoutinePaths(bdir);
      if (!nPaths.ok) {
        throw new Error(`bundle ${item.relDir}: ${nPaths.message}`);
      }
      codeHexRel = nPaths.codeHexRelPath;
    }

    const obligationId = `${bundleId}@${version}:${target}`;
    if (seen.has(obligationId)) {
      throw new Error(`duplicate catalog proof obligation ID: ${obligationId}`);
    }
    seen.add(obligationId);

    const relBundle = relative(repoRoot, bdir).split(sep).join("/");
    const bundleDirStr = relBundle.startsWith("..") ? bdir : relBundle;
    const specRel = relative(bdir, resolvedSpec.path).split(sep).join("/");
    out.push({
      obligationId,
      bundleId,
      version,
      bundleDir: bundleDirStr,
      target,
      proveTarget: toProveTarget(target),
      profile,
      codeHexRel,
      specRel,
      contractRel: v3Ctx !== null ? "." : "contract.json",
      hintsRel: findProofHintsRel(bdir, target),
      wasmExport,
      extraProveArgs,
    });
  }

  out.sort((a, b) => (a.obligationId < b.obligationId ? -1 : a.obligationId > b.obligationId ? 1 : 0));
  return out;
}

/** Deterministic obligation-ID partition for shard `shard` of `shards` (1-based). */
export function shardObligations(
  obligations: readonly CatalogProofObligation[],
  shard: number,
  shards: number,
): CatalogProofObligation[] {
  if (!Number.isInteger(shard) || !Number.isInteger(shards) || shards < 1 || shard < 1 || shard > shards) {
    throw new Error(`shard ${String(shard)} of ${String(shards)} is not a valid shard`);
  }
  const picked = obligations.filter((_, idx) => idx % shards === shard - 1);
  if (picked.length === 0) {
    throw new Error(`shard ${String(shard)} of ${String(shards)} has zero obligations (total ${String(obligations.length)})`);
  }
  return picked;
}

/** Verifies that shards `1..shards` cover every obligation exactly once with no empty shards. */
export function reconcileObligationShards(
  obligations: readonly CatalogProofObligation[],
  shards: number,
): { readonly ok: true; readonly total: number } | { readonly ok: false; readonly message: string } {
  if (!Number.isInteger(shards) || shards < 1) {
    return { ok: false, message: `invalid shard count: ${String(shards)}` };
  }
  if (obligations.length === 0) {
    return { ok: false, message: "zero catalog proof obligations discovered" };
  }
  const seen = new Set<string>();
  for (let s = 1; s <= shards; s++) {
    let slice: CatalogProofObligation[];
    try {
      slice = shardObligations(obligations, s, shards);
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : String(err) };
    }
    for (let i = 0; i < slice.length; i++) {
      const id = (slice[i] as CatalogProofObligation).obligationId;
      if (seen.has(id)) {
        return { ok: false, message: `obligation ${id} assigned to multiple shards` };
      }
      seen.add(id);
    }
  }
  if (seen.size !== obligations.length) {
    return {
      ok: false,
      message: `shard union covered ${String(seen.size)} of ${String(obligations.length)} obligations`,
    };
  }
  return { ok: true, total: seen.size };
}

/**
 * Independently walks `catalogDir` on disk to verify that:
 *   1. Every on-disk `spec.json` file is covered by at least one discovered obligation
 *      (catches unsealed or orphaned `spec.json` files).
 *   2. Every `manifest.json` arch entry declaring `spec.json` in `files` corresponds
 *      1-to-1 with a discovered obligation (catches silent discovery skips).
 */
export function reconcileCatalogInventory(
  obligations: readonly CatalogProofObligation[],
  catalogDir: string = join(ROOT, "catalog"),
  repoRoot: string = ROOT,
): CatalogInventoryReconcileResult {
  const absCat = resolve(catalogDir);
  if (!existsSync(absCat)) {
    return { ok: false, message: `catalog directory does not exist: ${absCat}` };
  }
  const diskSpecs = new Set<string>();
  let manifestSpecEntries = 0;

  const walk = (dir: string): string | null => {
    const entries = readdirSync(dir).sort();
    for (let i = 0; i < entries.length; i++) {
      const name = entries[i] as string;
      const full = join(dir, name);
      const st = statSync(full);
      if (st.isDirectory()) {
        const err = walk(full);
        if (err !== null) return err;
        continue;
      }
      if (!st.isFile()) continue;
      if (name === "spec.json") {
        diskSpecs.add(realpathSync(full));
      } else if (name === "manifest.json") {
        const raw = readFileSync(full, "utf8");
        const parsed = parseJson(raw, MAX_JSON_CHARS);
        if (!parsed.ok) {
          return `unreadable manifest.json at ${full}`;
        }
        const mObj = asObj(parsed.value);
        if (mObj === null) return `manifest.json is not an object at ${full}`;
        if (asString(objGet(mObj, "schema")) === "zerolang-manifest-v3") {
          const arches = asObj(objGet(mObj, "arches"));
          if (arches !== null) {
            for (let ai = 0; ai < arches.keys.length; ai++) {
              const akey = arches.keys[ai] as string;
              const aObj = asObj(arches.values[ai] ?? null);
              const filesObj = aObj !== null ? asObj(objGet(aObj, "files")) : null;
              if (
                filesObj !== null &&
                (filesObj.keys.indexOf("spec.json") >= 0 || filesObj.keys.indexOf(`${akey}/spec.json`) >= 0)
              ) {
                manifestSpecEntries += 1;
              }
            }
          }
        } else {
          const filesObj = asObj(objGet(mObj, "files"));
          if (filesObj !== null && filesObj.keys.indexOf("spec.json") >= 0) {
            manifestSpecEntries += 1;
          }
        }
      }
    }
    return null;
  };

  const walkErr = walk(absCat);
  if (walkErr !== null) return { ok: false, message: walkErr };

  const coveredSpecs = new Set<string>();
  for (let i = 0; i < obligations.length; i++) {
    const ob = obligations[i] as CatalogProofObligation;
    const specAbs = resolve(repoRoot, ob.bundleDir, ob.specRel);
    if (!existsSync(specAbs)) {
      return { ok: false, message: `discovered obligation ${ob.obligationId} points to missing spec ${specAbs}` };
    }
    coveredSpecs.add(realpathSync(specAbs));
  }

  for (const diskPath of diskSpecs) {
    if (!coveredSpecs.has(diskPath)) {
      const rel = relative(absCat, diskPath).split(sep).join("/");
      return {
        ok: false,
        message: `unsealed or orphaned spec.json on disk is not covered by discovery: ${rel}`,
      };
    }
  }

  if (manifestSpecEntries !== obligations.length) {
    return {
      ok: false,
      message: `manifest spec entry count (${String(manifestSpecEntries)}) disagrees with discovered obligations (${String(obligations.length)})`,
    };
  }

  return {
    ok: true,
    diskSpecFiles: diskSpecs.size,
    manifestSpecEntries,
    discoveredObligations: obligations.length,
  };
}

/**
 * Parses and validates a shrink-only `zerolang-catalog-prove-known-failing-v1` ledger.
 * Enforces sorted unique IDs and non-empty reasons; rejects stale IDs when `knownIds` is supplied.
 */
export function sha256File(filePath: string): string {
  return "sha256:" + createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function isSha256Digest(s: string | null): s is string {
  return s !== null && /^sha256:[0-9a-f]{64}$/.test(s);
}

/**
 * Validates and loads a shrink-only known-failing catalog ledger.
 * Every entry MUST pin `allowedVerdict` (`"UNKNOWN"` or `"TIMEOUT"` only — NEVER `"REFUTED"`,
 * `"VACUOUS"`, or `"ERROR"`) plus exact `codeSha256` and `specSha256` digests so any change
 * to a listed routine or any counterexample / error fails CI closed immediately.
 */
export function parseKnownFailingLedger(
  rawJson: string,
  knownIds?: ReadonlySet<string>,
):
  | {
      readonly ok: true;
      readonly ledger: KnownFailingLedger;
      readonly idSet: ReadonlySet<string>;
      readonly entryMap: ReadonlyMap<string, KnownFailingEntry>;
    }
  | { readonly ok: false; readonly message: string } {
  const parsed = parseJson(rawJson, MAX_JSON_CHARS);
  if (!parsed.ok) return { ok: false, message: `known-failing JSON parse error: ${parsed.message}` };
  const root = asObj(parsed.value);
  if (root === null) return { ok: false, message: "known-failing root must be a JSON object" };
  const schema = asString(objGet(root, "schema"));
  if (schema !== CATALOG_PROVE_KNOWN_FAILING_SCHEMA) {
    return { ok: false, message: `unsupported known-failing schema '${String(schema)}'` };
  }
  const rawEntries = asArr(objGet(root, "entries"));
  if (rawEntries === null) return { ok: false, message: "known-failing 'entries' must be an array" };

  const entries: KnownFailingEntry[] = [];
  const idSet = new Set<string>();
  const entryMap = new Map<string, KnownFailingEntry>();
  let prevId = "";
  for (let i = 0; i < rawEntries.length; i++) {
    const item = asObj(rawEntries[i] ?? null);
    if (item === null) return { ok: false, message: `known-failing entries[${String(i)}] must be an object` };
    const id = asString(objGet(item, "id"));
    const allowedVerdict = asString(objGet(item, "allowedVerdict"));
    const codeSha256 = asString(objGet(item, "codeSha256"));
    const specSha256 = asString(objGet(item, "specSha256"));
    const reason = asString(objGet(item, "reason"));
    if (id === null || id.trim().length === 0) {
      return { ok: false, message: `known-failing entries[${String(i)}].id must be a non-empty string` };
    }
    if (allowedVerdict !== "UNKNOWN" && allowedVerdict !== "TIMEOUT") {
      return {
        ok: false,
        message: `known-failing entries[${String(i)}].allowedVerdict must be 'UNKNOWN' or 'TIMEOUT' (got '${String(allowedVerdict)}'; REFUTED/VACUOUS/ERROR may never be exempted)`,
      };
    }
    if (!isSha256Digest(codeSha256)) {
      return { ok: false, message: `known-failing entries[${String(i)}].codeSha256 must be sha256:<64 hex>` };
    }
    if (!isSha256Digest(specSha256)) {
      return { ok: false, message: `known-failing entries[${String(i)}].specSha256 must be sha256:<64 hex>` };
    }
    if (reason === null || reason.trim().length === 0) {
      return { ok: false, message: `known-failing entries[${String(i)}].reason must be a non-empty string` };
    }
    if (idSet.has(id)) {
      return { ok: false, message: `duplicate known-failing obligation ID: ${id}` };
    }
    if (prevId.length > 0 && id < prevId) {
      return { ok: false, message: `known-failing entries must be sorted by id (${id} after ${prevId})` };
    }
    if (knownIds !== undefined && !knownIds.has(id)) {
      return { ok: false, message: `stale known-failing obligation ID not in catalog: ${id}` };
    }
    prevId = id;
    idSet.add(id);
    const entry: KnownFailingEntry = { id, allowedVerdict, codeSha256, specSha256, reason };
    entries.push(entry);
    entryMap.set(id, entry);
  }
  return { ok: true, ledger: { schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries }, idSet, entryMap };
}

/**
 * Evaluates shard outcomes against an optional shrink-only known-failing entry map.
 * An exemption applies ONLY when ALL of the following match:
 *   1. `obligationId` is listed in `knownFailing`
 *   2. `r.verdict === entry.allowedVerdict` (`"UNKNOWN"` or `"TIMEOUT"` — NEVER `"REFUTED"`, `"VACUOUS"`, or `"ERROR"`)
 *   3. `r.codeSha256 === entry.codeSha256` and `r.specSha256 === entry.specSha256`
 * Any counterexample (`REFUTED`), vacuity, error, or code/spec change immediately fails the shard.
 */
export function evaluateShardOutcomes(
  results: readonly CatalogObligationOutcome[],
  knownFailing: ReadonlyMap<string, KnownFailingEntry> | null,
): {
  readonly ok: boolean;
  readonly proved: number;
  readonly failed: number;
  readonly knownFailed: number;
  readonly unexpectedFailed: number;
  readonly unexpectedlyProved: readonly string[];
} {
  let proved = 0;
  let failed = 0;
  let knownFailed = 0;
  let unexpectedFailed = 0;
  const unexpectedlyProved: string[] = [];

  for (let i = 0; i < results.length; i++) {
    const r = results[i] as CatalogObligationOutcome;
    const entry = knownFailing !== null ? knownFailing.get(r.obligationId) : undefined;
    if (r.ok) {
      proved += 1;
      if (entry !== undefined) unexpectedlyProved.push(r.obligationId);
    } else {
      failed += 1;
      const verdictMatches =
        entry !== undefined &&
        (entry.allowedVerdict === "UNKNOWN" || entry.allowedVerdict === "TIMEOUT") &&
        r.verdict === entry.allowedVerdict;
      const hashesMatch =
        entry !== undefined &&
        r.codeSha256 !== undefined &&
        r.specSha256 !== undefined &&
        r.codeSha256 === entry.codeSha256 &&
        r.specSha256 === entry.specSha256;
      if (verdictMatches && hashesMatch) knownFailed += 1;
      else unexpectedFailed += 1;
    }
  }
  const ok = results.length > 0 && unexpectedFailed === 0 && unexpectedlyProved.length === 0;
  return { ok, proved, failed, knownFailed, unexpectedFailed, unexpectedlyProved };
}

/**
 * Computes the single higher-rlimit retry budget for an rlimit-exhausted `UNKNOWN`.
 * Returns `null` when retries are disabled (`explicitRetryRlimit === 0`), no base
 * `rlimit` is active, or the candidate budget is not strictly greater than `rlimit`.
 */
export function computeRetryRlimit(rlimit: number | undefined, explicitRetryRlimit?: number): number | null {
  if (rlimit === undefined || !Number.isInteger(rlimit) || rlimit < 1) return null;
  if (explicitRetryRlimit === 0) return null;
  const candidate =
    explicitRetryRlimit !== undefined
      ? Math.min(Math.floor(explicitRetryRlimit), MAX_SOLVER_RLIMIT)
      : Math.min(rlimit * DEFAULT_RETRY_RLIMIT_MULTIPLIER, MAX_SOLVER_RLIMIT);
  return candidate > rlimit ? candidate : null;
}

/**
 * Scales the per-VC wall timeout proportionally when an rlimit-exhausted retry bumps
 * `rlimit` (capped at `MAX_SOLVER_TIMEOUT_MS`), preventing slower runners from hitting
 * the base 60 s wall limit before completing the higher deterministic step budget.
 */
export function computeRetryTimeoutMs(
  baseTimeoutMs: number,
  baseRlimit: number | undefined,
  retryRlimit: number | undefined,
): number {
  if (
    baseRlimit === undefined ||
    retryRlimit === undefined ||
    !Number.isFinite(baseRlimit) ||
    !Number.isFinite(retryRlimit) ||
    baseRlimit < 1 ||
    retryRlimit <= baseRlimit
  ) {
    return baseTimeoutMs;
  }
  const scaled = Math.ceil(baseTimeoutMs * (retryRlimit / baseRlimit));
  return Math.max(baseTimeoutMs, Math.min(scaled, MAX_SOLVER_TIMEOUT_MS));
}

function isSiblingCancellationDetail(detail: string | null): boolean {
  if (detail === null) return false;
  return /\bcancelled\b/i.test(detail) || detail.indexOf("pool closed") >= 0;
}

/**
 * Returns true ONLY when a `zero prove --json` receipt returned `verdict === "UNKNOWN"`
 * solely because one or more proof VCs exhausted the deterministic solver `rlimit`
 * (`steps >= rlimit`), allowing parallel sibling VCs that were aborted by `waveAbort`
 * (`status === "timeout"` with a cancellation detail or undispatched pre-abort skip).
 * Never triggers on `REFUTED`, `VACUOUS`, `ERROR`, genuine `TIMEOUT`, failed
 * `non_vacuity` VCs, or genuine incompleteness (`steps < rlimit`).
 */
export function isResourceExhaustionUnknown(repObj: JsonObject, rlimit: number | undefined): boolean {
  if (rlimit === undefined || !Number.isInteger(rlimit) || rlimit < 1) return false;
  if (asString(objGet(repObj, "verdict")) !== "UNKNOWN") return false;

  const vcs = asArr(objGet(repObj, "vcs"));
  const solvedQueries = asArr(objGet(repObj, "solved_queries"));
  if (vcs === null || vcs.length === 0 || solvedQueries === null || solvedQueries.length === 0) {
    return false;
  }

  // Record the final solved query (status + steps + detail) for each VC name.
  const finalQueryByVc = new Map<string, { status: string; steps: number | null; detail: string | null }>();
  for (let i = 0; i < solvedQueries.length; i++) {
    const q = asObj(solvedQueries[i] ?? null);
    if (q === null) continue;
    const role = asString(objGet(q, "role"));
    if (role === "non_vacuity" || role === "callee_non_vacuity") continue;
    const vcName = asString(objGet(q, "vc_name"));
    const status = asString(objGet(q, "status"));
    if (vcName === null || status === null) continue;
    const steps = asSafeInt(objGet(q, "steps"));
    const detail = asString(objGet(q, "detail"));
    finalQueryByVc.set(vcName, { status, steps, detail });
  }

  let exhaustedProofVcs = 0;
  for (let i = 0; i < vcs.length; i++) {
    const vc = asObj(vcs[i] ?? null);
    if (vc === null) return false;
    const kind = asString(objGet(vc, "kind"));
    const status = asString(objGet(vc, "status"));
    const name = asString(objGet(vc, "name"));
    if (kind === null || status === null || name === null) return false;
    if (kind === "non_vacuity") {
      if (status !== "sat") return false;
      continue;
    }
    if (status === "unsat") continue;
    const finalQ = finalQueryByVc.get(name);
    if (status === "timeout") {
      // Allow only sibling VCs cancelled by waveAbort after another VC exhausted rlimit;
      // genuine wall-clock timeouts (e.g., "z3 timed out after ...ms" or missing detail) still refuse retry.
      if (finalQ === undefined) continue;
      if (finalQ.status === "timeout" && isSiblingCancellationDetail(finalQ.detail)) continue;
      return false;
    }
    if (status !== "unknown") return false;
    if (finalQ === undefined || finalQ.status !== "unknown" || finalQ.steps === null || finalQ.steps < rlimit) {
      return false;
    }
    exhaustedProofVcs += 1;
  }
  return exhaustedProofVcs > 0;
}

/**
 * Returns true when a `zero prove --json` receipt contains at least one genuine
 * wall-clock VC timeout (excluding parallel sibling VCs aborted by `waveAbort`).
 */
export function hasGenuineVcTimeout(repObj: JsonObject): boolean {
  const vcs = asArr(objGet(repObj, "vcs"));
  if (vcs === null || vcs.length === 0) return false;

  const solvedQueries = asArr(objGet(repObj, "solved_queries"));
  const finalQueryByVc = new Map<string, { status: string; detail: string | null }>();
  if (solvedQueries !== null) {
    for (let i = 0; i < solvedQueries.length; i++) {
      const q = asObj(solvedQueries[i] ?? null);
      if (q === null) continue;
      const vcName = asString(objGet(q, "vc_name"));
      const status = asString(objGet(q, "status"));
      if (vcName === null || status === null) continue;
      finalQueryByVc.set(vcName, { status, detail: asString(objGet(q, "detail")) });
    }
  }

  for (let i = 0; i < vcs.length; i++) {
    const vc = asObj(vcs[i] ?? null);
    if (vc === null) continue;
    const status = asString(objGet(vc, "status"));
    const name = asString(objGet(vc, "name"));
    if (status !== "timeout" || name === null) continue;
    const finalQ = finalQueryByVc.get(name);
    if (finalQ === undefined) continue;
    if (!isSiblingCancellationDetail(finalQ.detail)) {
      return true;
    }
  }
  return false;
}

/**
 * Classifies a non-`PROVED` `zero prove --json` receipt verdict, promoting only undecided
 * (`UNKNOWN` / `TIMEOUT`) outcomes to `"TIMEOUT"` when wall budget was exceeded or a VC
 * genuinely timed out. Never masks `REFUTED`, `VACUOUS`, or `ERROR` as `TIMEOUT`.
 */
export function classifyNonProvedReceiptVerdict(
  repObj: JsonObject,
  repVerdict: string,
  attemptMs: number,
  watchdogMs: number,
): string {
  if (
    (repVerdict === "UNKNOWN" || repVerdict === "TIMEOUT") &&
    (hasGenuineVcTimeout(repObj) || attemptMs >= watchdogMs)
  ) {
    return "TIMEOUT";
  }
  return repVerdict;
}

export function buildProveCliArgs(
  obligation: CatalogProofObligation,
  opts: {
    readonly root: string;
    readonly wasmTempDir?: string;
    readonly rlimit?: number;
    readonly timeoutMs?: number;
    readonly seed?: number;
    readonly noCache?: boolean;
  },
): string[] {
  const bdir = resolve(opts.root, obligation.bundleDir);
  const specPath = join(bdir, obligation.specRel);
  const contractPath = join(bdir, obligation.contractRel);
  const hexPath = join(bdir, obligation.codeHexRel);
  const args: string[] = ["--experimental=prove", "prove"];

  if (isWasmTarget(obligation.target)) {
    if (opts.wasmTempDir === undefined || obligation.wasmExport === null) {
      throw new Error(`wasm obligation ${obligation.obligationId} requires wasmTempDir and export`);
    }
    const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
    if (!parsed.ok) {
      throw new Error(`invalid wasm hex in ${obligation.obligationId}`);
    }
    const safeName = obligation.obligationId.replace(/[^a-zA-Z0-9_.-]/g, "_");
    const wasmPath = join(opts.wasmTempDir, `${safeName}.wasm`);
    writeFileSync(wasmPath, Buffer.from(parsed.bytes));
    args.push("--target", obligation.proveTarget, "--wasm", wasmPath, "--func", obligation.wasmExport);
  } else {
    args.push("--target", obligation.proveTarget);
    if (obligation.proveTarget === "linux-aarch64") {
      args.push("--profile", obligation.profile);
    }
    args.push("--hex", hexPath, "--contract", contractPath);
  }

  args.push("--spec", specPath);
  if (obligation.hintsRel !== null) {
    args.push("--hints", join(bdir, obligation.hintsRel));
  }
  for (let i = 0; i < obligation.extraProveArgs.length; i++) {
    args.push(obligation.extraProveArgs[i] as string);
  }
  args.push("--solver", "z3");
  if (opts.rlimit !== undefined) {
    args.push("--rlimit", String(opts.rlimit));
  }
  if (opts.timeoutMs !== undefined) {
    args.push("--timeout-ms", String(opts.timeoutMs));
  }
  if (opts.seed !== undefined) {
    args.push("--seed", String(opts.seed));
  }
  if (opts.noCache === true) {
    args.push("--no-cache");
  }
  args.push("--json");
  return args;
}

function invokeZeroCli(args: readonly string[], root: string, timeoutMs: number) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(root, zeroBin), args, {
      cwd: root,
      encoding: "utf8",
      timeout: timeoutMs,
      killSignal: "SIGKILL",
    });
  }
  return spawnSync(process.execPath, [join(root, "src", "cli.ts"), ...args], {
    cwd: root,
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
  });
}

export function runCatalogProveShard(opts: {
  readonly catalogDir?: string;
  readonly repoRoot?: string;
  readonly shard: number;
  readonly shards: number;
  readonly rlimit?: number;
  readonly retryRlimit?: number;
  readonly maxRetries?: number;
  readonly timeoutMs?: number;
  readonly noCache?: boolean;
  readonly requireZ3?: boolean;
  readonly knownFailingPath?: string;
}): CatalogProveShardReport {
  const repoRoot = opts.repoRoot ?? ROOT;
  const catalogDir = opts.catalogDir ?? join(repoRoot, "catalog");
  const rlimit = opts.rlimit;
  const retryRlimit = computeRetryRlimit(rlimit, opts.retryRlimit);
  const maxRetries =
    opts.maxRetries !== undefined && Number.isInteger(opts.maxRetries) && opts.maxRetries >= 0
      ? opts.maxRetries
      : DEFAULT_MAX_RETRIES;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_CATALOG_PROVE_TIMEOUT_MS;
  const requireZ3 = opts.requireZ3 ?? process.env["ZERO_REQUIRE_Z3"] === "1";

  const z3Check = spawnSync("z3", ["--version"], { encoding: "utf8" });
  if (z3Check.status !== 0) {
    if (requireZ3) {
      throw new Error("ZERO_REQUIRE_Z3=1 is set but z3 is missing from PATH");
    }
    throw new Error("z3 is not installed on PATH; catalog proof shard fails closed");
  }

  const all = discoverCatalogProofObligations(catalogDir, repoRoot);
  const inv = reconcileCatalogInventory(all, catalogDir, repoRoot);
  if (!inv.ok) {
    throw new Error(`catalog inventory reconciliation failed: ${inv.message}`);
  }
  const rec = reconcileObligationShards(all, opts.shards);
  if (!rec.ok) {
    throw new Error(`obligation shard reconciliation failed: ${rec.message}`);
  }
  let knownFailingMap: ReadonlyMap<string, KnownFailingEntry> | null = null;
  if (opts.knownFailingPath !== undefined && opts.knownFailingPath.length > 0) {
    const allIds = new Set(all.map((o) => o.obligationId));
    const parsedKf = parseKnownFailingLedger(readFileSync(resolve(opts.knownFailingPath), "utf8"), allIds);
    if (!parsedKf.ok) {
      throw new Error(`invalid --known-failing ledger: ${parsedKf.message}`);
    }
    knownFailingMap = parsedKf.entryMap;
  }
  const slice = shardObligations(all, opts.shard, opts.shards);

  const wasmTempDir = mkdtempSync(join(tmpdir(), "zl-cat-prove-"));
  const results: CatalogObligationOutcome[] = [];
  const tStart = Date.now();

  const runOnce = (
    ob: CatalogProofObligation,
    runRlimit: number | undefined,
    runSeed: number,
    runTimeoutMs: number,
  ): { ok: boolean; verdict: string; message: string | null; repObj: JsonObject | null; attemptMs: number } => {
    const attemptWatchdogMs = Math.max(runTimeoutMs * 3, 60_000);
    const argv = buildProveCliArgs(ob, {
      root: repoRoot,
      wasmTempDir,
      rlimit: runRlimit,
      timeoutMs: runTimeoutMs,
      seed: runSeed,
      noCache: opts.noCache,
    });
    const aStart = Date.now();
    const res = invokeZeroCli(argv, repoRoot, attemptWatchdogMs);
    const attemptMs = Date.now() - aStart;
    const killedByTimeout =
      (res.error !== undefined && res.error.message.indexOf("ETIMEDOUT") >= 0) ||
      res.signal === "SIGKILL" ||
      res.signal === "SIGTERM";
    if (killedByTimeout) {
      return {
        ok: false,
        verdict: "TIMEOUT",
        message: `obligation process watchdog (${String(attemptWatchdogMs)}ms) exceeded after ${String(attemptMs)}ms`,
        repObj: null,
        attemptMs,
      };
    }
    if (res.error !== undefined) {
      return { ok: false, verdict: "ERROR", message: res.error.message, repObj: null, attemptMs };
    }
    const parsed = parseJson(res.stdout);
    const repObj = parsed.ok ? asObj(parsed.value) : null;
    if (repObj === null) {
      if (attemptMs >= attemptWatchdogMs) {
        return {
          ok: false,
          verdict: "TIMEOUT",
          message: `obligation process watchdog (${String(attemptWatchdogMs)}ms) exceeded after ${String(attemptMs)}ms`,
          repObj: null,
          attemptMs,
        };
      }
      return {
        ok: false,
        verdict: "ERROR",
        message: `non-JSON output (exit ${String(res.status)}): ${(res.stderr || res.stdout).slice(0, 200)}`,
        repObj: null,
        attemptMs,
      };
    }
    const repOk = asBool(objGet(repObj, "ok")) === true;
    const repVerdict = asString(objGet(repObj, "verdict")) ?? "ERROR";
    if (res.status === 0 && repOk && repVerdict === "PROVED") {
      return { ok: true, verdict: repVerdict, message: null, repObj, attemptMs };
    }
    const classified = classifyNonProvedReceiptVerdict(repObj, repVerdict, attemptMs, attemptWatchdogMs);
    if (classified === "TIMEOUT") {
      return {
        ok: false,
        verdict: "TIMEOUT",
        message: `obligation exceeded wall timeout (${String(runTimeoutMs)}ms/VC, elapsed ${String(attemptMs)}ms)`,
        repObj,
        attemptMs,
      };
    }
    return {
      ok: false,
      verdict: classified,
      message: asString(objGet(repObj, "message")) ?? `exit=${String(res.status)} verdict=${classified}`,
      repObj,
      attemptMs,
    };
  };

  try {
    for (let i = 0; i < slice.length; i++) {
      const ob = slice[i] as CatalogProofObligation;
      const bdir = resolve(repoRoot, ob.bundleDir);
      const codeSha256 = sha256File(join(bdir, ob.codeHexRel));
      const specSha256 = sha256File(join(bdir, ob.specRel));
      const kfEntry = knownFailingMap !== null ? knownFailingMap.get(ob.obligationId) : undefined;
      const t0 = Date.now();
      let ok = false;
      let verdict = "ERROR";
      let message: string | null = null;
      let retriedWithRlimit: number | undefined;
      const seedsTried: number[] = [0];
      try {
        let currentRlimit = rlimit;
        let currentTimeoutMs = timeoutMs;
        let last = runOnce(ob, currentRlimit, 0, currentTimeoutMs);
        ok = last.ok;
        verdict = last.verdict;
        message = last.message;

        const isPinnedKnownEntry =
          kfEntry !== undefined &&
          kfEntry.codeSha256 === codeSha256 &&
          kfEntry.specSha256 === specSha256 &&
          (kfEntry.allowedVerdict === "UNKNOWN" || kfEntry.allowedVerdict === "TIMEOUT") &&
          verdict === kfEntry.allowedVerdict;

        // Bounded fresh-seed retry on undecided UNKNOWN/TIMEOUT (never REFUTED/VACUOUS/ERROR,
        // and never retrying already-pinned known-failing entries). When UNKNOWN was caused
        // solely by rlimit exhaustion — or when a slow runner hit TIMEOUT before finishing the
        // base rlimit — bump rlimit to retryRlimit and scale wall timeout proportionally so
        // fast and slow runners execute the exact same deterministic retry budget.
        for (let attempt = 1; !ok && !isPinnedKnownEntry && attempt <= maxRetries; attempt++) {
          if (verdict !== "UNKNOWN" && verdict !== "TIMEOUT") break;
          const canBumpBudget =
            retryRlimit !== null &&
            currentRlimit !== undefined &&
            retryRlimit > currentRlimit &&
            (verdict === "TIMEOUT" ||
              (verdict === "UNKNOWN" &&
                last.repObj !== null &&
                isResourceExhaustionUnknown(last.repObj, currentRlimit)));
          if (canBumpBudget) {
            currentTimeoutMs = computeRetryTimeoutMs(timeoutMs, rlimit, retryRlimit);
            currentRlimit = retryRlimit;
            retriedWithRlimit = retryRlimit;
          } else if (verdict === "UNKNOWN" && opts.retryRlimit === 0) {
            // Explicit --retry-rlimit 0 disables retries for rlimit-exhausted unknowns.
            break;
          }
          seedsTried.push(attempt);
          last = runOnce(ob, currentRlimit, attempt, currentTimeoutMs);
          ok = last.ok;
          verdict = last.verdict;
          message = last.message;
        }
      } catch (err) {
        message = err instanceof Error ? err.message : String(err);
      }
      const outcome: CatalogObligationOutcome = {
        obligationId: ob.obligationId,
        target: ob.target,
        ok,
        verdict,
        elapsedMs: Date.now() - t0,
        message,
        codeSha256,
        specSha256,
        ...(seedsTried.length > 1 ? { attempts: seedsTried.length, seedsTried } : {}),
        ...(retriedWithRlimit !== undefined ? { retriedWithRlimit } : {}),
      };
      results.push(outcome);
    }
  } finally {
    rmSync(wasmTempDir, { recursive: true, force: true });
  }

  const evalSummary = evaluateShardOutcomes(results, knownFailingMap);
  return {
    schema: CATALOG_PROVE_SHARD_SCHEMA,
    ok: evalSummary.ok,
    shard: opts.shard,
    shards: opts.shards,
    totalObligations: all.length,
    shardObligations: slice.length,
    proved: evalSummary.proved,
    failed: evalSummary.failed,
    knownFailed: evalSummary.knownFailed,
    unexpectedFailed: evalSummary.unexpectedFailed,
    unexpectedlyProved: evalSummary.unexpectedlyProved,
    elapsedMs: Date.now() - tStart,
    results,
  };
}

function wholeCount(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined || value.trim() === "") return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`${name} must be a whole number >= 1`);
  }
  return n;
}

function main(argv: readonly string[]): number {
  const flag = (name: string): string | undefined => {
    const idx = argv.indexOf(name);
    return idx === -1 ? undefined : argv[idx + 1];
  };
  try {
    const shard = wholeCount(flag("--shard") ?? process.env["CATALOG_PROVE_SHARD"], 1, "shard");
    const shards = wholeCount(flag("--shards") ?? process.env["CATALOG_PROVE_SHARDS"], 1, "shards");
    const rlimitRaw = flag("--rlimit") ?? process.env["CATALOG_PROVE_RLIMIT"];
    const rlimit = rlimitRaw !== undefined && rlimitRaw.trim() !== "" ? wholeCount(rlimitRaw, 1, "rlimit") : undefined;
    const retryRlimitRaw = flag("--retry-rlimit") ?? process.env["CATALOG_PROVE_RETRY_RLIMIT"];
    let retryRlimit: number | undefined;
    if (retryRlimitRaw !== undefined && retryRlimitRaw.trim() !== "") {
      const parsedRetry = Number(retryRlimitRaw);
      if (!Number.isInteger(parsedRetry) || parsedRetry < 0) {
        throw new Error("retry-rlimit must be a whole number >= 0");
      }
      retryRlimit = parsedRetry;
    }
    const maxRetriesRaw = flag("--max-retries") ?? process.env["CATALOG_PROVE_MAX_RETRIES"];
    let maxRetries: number | undefined;
    if (maxRetriesRaw !== undefined && maxRetriesRaw.trim() !== "") {
      const parsedMax = Number(maxRetriesRaw);
      if (!Number.isInteger(parsedMax) || parsedMax < 0 || parsedMax > 8) {
        throw new Error("max-retries must be a whole number in [0, 8]");
      }
      maxRetries = parsedMax;
    }
    const timeoutMs = wholeCount(flag("--timeout-ms"), DEFAULT_CATALOG_PROVE_TIMEOUT_MS, "timeout-ms");
    const catalogDir = flag("--catalog-dir") ?? join(ROOT, "catalog");
    const knownFailingPath = flag("--known-failing") ?? process.env["CATALOG_PROVE_KNOWN_FAILING"];
    const jsonOut = argv.includes("--json");
    const noCache = argv.includes("--no-cache");

    const all = discoverCatalogProofObligations(catalogDir, ROOT);
    if (argv.includes("--reconcile")) {
      const inv = reconcileCatalogInventory(all, catalogDir, ROOT);
      if (!inv.ok) {
        process.stderr.write(`catalog prove inventory reconcile failed: ${inv.message}\n`);
        return 1;
      }
      const rec = reconcileObligationShards(all, shards);
      if (!rec.ok) {
        process.stderr.write(`catalog prove reconcile failed: ${rec.message}\n`);
        return 1;
      }
      let knownFailingCount = 0;
      if (knownFailingPath !== undefined && knownFailingPath.length > 0) {
        const allIds = new Set(all.map((o) => o.obligationId));
        const kf = parseKnownFailingLedger(readFileSync(resolve(knownFailingPath), "utf8"), allIds);
        if (!kf.ok) {
          process.stderr.write(`catalog prove known-failing check failed: ${kf.message}\n`);
          return 1;
        }
        knownFailingCount = kf.ledger.entries.length;
      }
      if (jsonOut) {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            totalObligations: rec.total,
            diskSpecFiles: inv.diskSpecFiles,
            manifestSpecEntries: inv.manifestSpecEntries,
            knownFailingCount,
            shards,
          }) + "\n",
        );
      } else {
        process.stdout.write(
          `reconciled ${String(rec.total)} catalog proof obligations (${String(inv.diskSpecFiles)} spec files) across ${String(shards)} shards\n`,
        );
      }
      return 0;
    }

    if (argv.includes("--list")) {
      const slice = shardObligations(all, shard, shards);
      const lines: string[] = [];
      for (let i = 0; i < slice.length; i++) {
        lines.push((slice[i] as CatalogProofObligation).obligationId);
      }
      process.stdout.write(lines.join("\n") + "\n");
      return 0;
    }

    const report = runCatalogProveShard({
      catalogDir,
      repoRoot: ROOT,
      shard,
      shards,
      rlimit,
      retryRlimit,
      maxRetries,
      timeoutMs,
      noCache,
      requireZ3: process.env["ZERO_REQUIRE_Z3"] === "1",
      knownFailingPath,
    });

    if (jsonOut) {
      process.stdout.write(JSON.stringify(report) + "\n");
    }
    process.stderr.write(
      `catalog prove shard ${String(report.shard)}/${String(report.shards)}: ${String(report.proved)}/${String(report.shardObligations)} PROVED, ${String(report.knownFailed ?? 0)} known-failing, ${String(report.unexpectedFailed ?? report.failed)} unexpected-failing (${String(report.elapsedMs)} ms)\n`,
    );
    for (let i = 0; i < report.results.length; i++) {
      const r = report.results[i] as CatalogObligationOutcome;
      if (!r.ok) {
        process.stderr.write(`  FAIL ${r.obligationId} [${r.verdict}] (${String(r.elapsedMs)}ms): ${r.message ?? ""}\n`);
      }
    }
    for (const up of report.unexpectedlyProved ?? []) {
      process.stderr.write(`  SHRINK-LEDGER ${up}: listed in known-failing but now PROVED; remove it\n`);
    }
    return report.ok ? 0 : 1;
  } catch (err) {
    process.stderr.write(`catalog-prove-shard: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = main(process.argv.slice(2));
}
