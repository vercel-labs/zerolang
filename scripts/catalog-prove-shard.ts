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
 *     [--rlimit N] [--timeout-ms N] [--no-cache] [--json] [--catalog-dir DIR]
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { MAX_JSON_CHARS, asBool, asObj, asString, objGet, parseJson } from "../src/catalog/json.ts";
import { discoverCatalogBundleDirs, resolveBundleFileOnDisk, resolveV3BundleContext } from "../src/catalog/layout.ts";
import { readContainedRegularFile, resolveSealedRoutinePaths, resolveSealedWasmRoutinePaths, validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { isWasmTarget } from "../src/wasm/targets.ts";
import { ROOT } from "../test/harness.ts";

export const CATALOG_PROVE_SHARD_SCHEMA = "zerolang-catalog-prove-shard-v1";
export const DEFAULT_CATALOG_PROVE_TIMEOUT_MS = 60_000;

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
        cObj = archEntry !== null ? asObj(objGet(archEntry, "contract")) : null;
      } else {
        const filesObj = mObj !== null ? asObj(objGet(mObj, "files")) : null;
        if (filesObj !== null && filesObj.keys.indexOf("spec.json") < 0) continue;
      }
    }
    const resolvedSpec = resolveBundleFileOnDisk(bdir, "spec.json");
    if (resolvedSpec === null) continue;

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

export function buildProveCliArgs(
  obligation: CatalogProofObligation,
  opts: {
    readonly root: string;
    readonly wasmTempDir?: string;
    readonly rlimit?: number;
    readonly timeoutMs?: number;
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
    });
  }
  return spawnSync(process.execPath, [join(root, "src", "cli.ts"), ...args], {
    cwd: root,
    encoding: "utf8",
    timeout: timeoutMs,
  });
}

export function runCatalogProveShard(opts: {
  readonly catalogDir?: string;
  readonly repoRoot?: string;
  readonly shard: number;
  readonly shards: number;
  readonly rlimit?: number;
  readonly timeoutMs?: number;
  readonly noCache?: boolean;
  readonly requireZ3?: boolean;
}): CatalogProveShardReport {
  const repoRoot = opts.repoRoot ?? ROOT;
  const catalogDir = opts.catalogDir ?? join(repoRoot, "catalog");
  const rlimit = opts.rlimit;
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
  const rec = reconcileObligationShards(all, opts.shards);
  if (!rec.ok) {
    throw new Error(`obligation shard reconciliation failed: ${rec.message}`);
  }
  const slice = shardObligations(all, opts.shard, opts.shards);

  const wasmTempDir = mkdtempSync(join(tmpdir(), "zl-cat-prove-"));
  const results: CatalogObligationOutcome[] = [];
  let proved = 0;
  let failed = 0;
  const tStart = Date.now();

  try {
    for (let i = 0; i < slice.length; i++) {
      const ob = slice[i] as CatalogProofObligation;
      const t0 = Date.now();
      let ok = false;
      let verdict = "ERROR";
      let message: string | null = null;
      try {
        const argv = buildProveCliArgs(ob, {
          root: repoRoot,
          wasmTempDir,
          rlimit,
          timeoutMs,
          noCache: opts.noCache,
        });
        const res = invokeZeroCli(argv, repoRoot, Math.max(timeoutMs * 3, 60_000));
        if (res.error !== undefined) {
          message = res.error.message;
        } else {
          const parsed = parseJson(res.stdout);
          const repObj = parsed.ok ? asObj(parsed.value) : null;
          if (repObj === null) {
            message = `non-JSON output (exit ${String(res.status)}): ${(res.stderr || res.stdout).slice(0, 200)}`;
          } else {
            const repOk = asBool(objGet(repObj, "ok")) === true;
            const repVerdict = asString(objGet(repObj, "verdict")) ?? "UNKNOWN";
            verdict = repVerdict;
            if (res.status === 0 && repOk && repVerdict === "PROVED") {
              ok = true;
            } else {
              message = asString(objGet(repObj, "message")) ?? `exit=${String(res.status)} verdict=${repVerdict}`;
            }
          }
        }
      } catch (err) {
        message = err instanceof Error ? err.message : String(err);
      }
      if (ok) proved += 1;
      else failed += 1;
      results.push({
        obligationId: ob.obligationId,
        target: ob.target,
        ok,
        verdict,
        elapsedMs: Date.now() - t0,
        message,
      });
    }
  } finally {
    rmSync(wasmTempDir, { recursive: true, force: true });
  }

  return {
    schema: CATALOG_PROVE_SHARD_SCHEMA,
    ok: failed === 0 && proved === slice.length && slice.length > 0,
    shard: opts.shard,
    shards: opts.shards,
    totalObligations: all.length,
    shardObligations: slice.length,
    proved,
    failed,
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
    const rlimitRaw = flag("--rlimit");
    const rlimit = rlimitRaw !== undefined ? wholeCount(rlimitRaw, 1, "rlimit") : undefined;
    const timeoutMs = wholeCount(flag("--timeout-ms"), DEFAULT_CATALOG_PROVE_TIMEOUT_MS, "timeout-ms");
    const catalogDir = flag("--catalog-dir") ?? join(ROOT, "catalog");
    const jsonOut = argv.includes("--json");
    const noCache = argv.includes("--no-cache");

    const all = discoverCatalogProofObligations(catalogDir, ROOT);
    if (argv.includes("--reconcile")) {
      const rec = reconcileObligationShards(all, shards);
      if (!rec.ok) {
        process.stderr.write(`catalog prove reconcile failed: ${rec.message}\n`);
        return 1;
      }
      if (jsonOut) {
        process.stdout.write(JSON.stringify({ ok: true, totalObligations: rec.total, shards }) + "\n");
      } else {
        process.stdout.write(`reconciled ${String(rec.total)} catalog proof obligations across ${String(shards)} shards\n`);
      }
      return 0;
    }

    if (argv.includes("--list")) {
      const slice = shardObligations(all, shard, shards);
      for (let i = 0; i < slice.length; i++) {
        process.stdout.write((slice[i] as CatalogProofObligation).obligationId + "\n");
      }
      return 0;
    }

    const report = runCatalogProveShard({
      catalogDir,
      repoRoot: ROOT,
      shard,
      shards,
      rlimit,
      timeoutMs,
      noCache,
      requireZ3: process.env["ZERO_REQUIRE_Z3"] === "1",
    });

    if (jsonOut) {
      process.stdout.write(JSON.stringify(report) + "\n");
    } else {
      process.stderr.write(
        `catalog prove shard ${String(report.shard)}/${String(report.shards)}: ${String(report.proved)}/${String(report.shardObligations)} PROVED (${String(report.elapsedMs)} ms)\n`,
      );
      for (let i = 0; i < report.results.length; i++) {
        const r = report.results[i] as CatalogObligationOutcome;
        if (!r.ok) {
          process.stderr.write(`  FAIL ${r.obligationId} [${r.verdict}]: ${r.message ?? ""}\n`);
        }
      }
    }
    return report.ok ? 0 : 1;
  } catch (err) {
    process.stderr.write(`catalog-prove-shard: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exit(main(process.argv.slice(2)));
}
