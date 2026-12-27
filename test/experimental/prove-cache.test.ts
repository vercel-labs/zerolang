/**
 * Focused Speed step 3 tests for the external LRU proof cache (`cache.ts` + CLI integration):
 *  1. Content-addressed cache key invalidates on every single soundness-relevant input.
 *  2. Fail-closed refusal of non-PROVED, EMITTED, unfinished, tampered, or symlinked entries.
 *  3. True LRU eviction under size cap (default 100 MB = 104,857,600 bytes) + `--clear-cache`.
 *  4. Live CLI end-to-end cache hit/miss, `--no-cache`, `--clear-cache`, and wasm32 func index.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { test } from "node:test";

import {
  clearProofCache,
  computeProofCacheKey,
  computeQuerySetDigest,
  defaultProveCacheDir,
  isCacheableProofOutcome,
  PROVE_CACHE_DEFAULT_MAX_BYTES,
  PROVE_CACHE_DEFAULT_MAX_MB,
  PROVE_CACHE_SCHEMA,
  readProofCacheEntry,
  writeProofCacheEntry,
  type CachedProofRecord,
  type ProofCacheKeyInputs,
  type SolvedQueryRecord,
} from "../../src/experimental/prove/index.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function runZeroCli(args: readonly string[], timeoutMs = 60_000) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
}

function baseKeyInputs(): ProofCacheKeyInputs {
  return {
    target: "linux-x86_64",
    profileId: "zerolang-func-v2",
    proofMode: "full",
    ctModel: null,
    codeSha256: "sha256:" + "11".repeat(32),
    sliceOffset: 0,
    sliceLength: 28,
    linkedImageSha256: "sha256:" + "22".repeat(32),
    wasmFuncIndex: null,
    specSha256: "sha256:" + "33".repeat(32),
    hintsSha256: "sha256:" + "44".repeat(32),
    contractSha256: "sha256:" + "55".repeat(32),
    fragmentExits: [0x109, -0x249e1],
    callees: [{ targetOffset: -0x120, edgeKind: "call", calleeKey: "sha256:" + "66".repeat(32) }],
    vcSetSha256: "sha256:" + "77".repeat(32),
    lowering: "x64-ir-v1",
    irSchema: "zerolang-ir-x64-v1",
    solverMode: "portfolio",
    primarySolver: "z3",
    primarySolverVersion: "Z3 version 5.4.1 - 64 bit",
    secondarySolver: "bitwuzla",
    secondarySolverVersion: "0.11.1",
    crosscheckEnabled: false,
    timeoutMs: 15_000,
    semanticsVersion: "sem-v1",
    proverVersion: "prove-v2",
    checkerVersion: "gate0-v2",
  };
}

function makeValidRecord(key: string, pad = ""): CachedProofRecord {
  const queries: SolvedQueryRecord[] = [
    {
      vc_name: "vc_non_vacuity",
      role: "non_vacuity",
      part_index: null,
      query_sha256: "sha256:" + "aa".repeat(32),
      solver: "z3",
      status: "sat",
      ms: 12,
      reduction_checked: false,
      callee_target: null,
    },
    {
      vc_name: "vc_entry_0_ret",
      role: "original",
      part_index: null,
      query_sha256: "sha256:" + "bb".repeat(32),
      solver: "z3",
      status: "unsat",
      ms: 25,
      reduction_checked: false,
      callee_target: pad.length > 0 ? pad : null,
    },
  ];
  return {
    schema: PROVE_CACHE_SCHEMA,
    key,
    ok: true,
    verdict: "PROVED",
    code: "ok",
    profile: "zerolang-func-v2",
    proof_mode: "full",
    smt_only: false,
    solver: "z3",
    solver_version: "Z3 version 5.4.1 - 64 bit",
    solver_mode: "single",
    secondary_solver: null,
    secondary_solver_version: null,
    crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
    solved_query_set_sha256: computeQuerySetDigest(queries),
    vcs: [
      {
        name: "vc_non_vacuity",
        kind: "non_vacuity",
        status: "sat",
        ms: 12,
        sha256: "sha256:" + "aa".repeat(32),
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: ["sha256:" + "aa".repeat(32)],
      },
      {
        name: "vc_entry_0_ret",
        kind: "proof",
        status: "unsat",
        ms: 25,
        sha256: "sha256:" + "bb".repeat(32),
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: ["sha256:" + "bb".repeat(32)],
      },
    ],
    solved_queries: queries,
  };
}

test("computeProofCacheKey invalidates on every soundness-relevant input and canonicalizes exit/callee order", () => {
  const base = baseKeyInputs();
  const baseKey = computeProofCacheKey(base);
  assert.match(baseKey, /^sha256:[0-9a-f]{64}$/);

  // Reordering fragmentExits or callees yields identical key
  const reordered = {
    ...base,
    fragmentExits: [-0x249e1, 0x109],
  };
  assert.equal(computeProofCacheKey(reordered), baseKey);
  assert.notEqual(computeProofCacheKey({ ...base, smtOnly: true }), baseKey, "smtOnly must invalidate cache key");

  // Every single soundness-relevant field mutation MUST change the key
  const mutations: { label: string; patch: Partial<ProofCacheKeyInputs> }[] = [
    { label: "target", patch: { target: "linux-aarch64" } },
    { label: "profileId", patch: { profileId: "zerolang-leaf-v1" } },
    { label: "proofMode", patch: { proofMode: "functional" } },
    { label: "ctModel", patch: { ctModel: "x86_64-doitm-v1" } },
    { label: "codeSha256", patch: { codeSha256: "sha256:" + "ff".repeat(32) } },
    { label: "sliceOffset", patch: { sliceOffset: 16 } },
    { label: "sliceLength", patch: { sliceLength: 32 } },
    { label: "linkedImageSha256", patch: { linkedImageSha256: null } },
    { label: "wasmFuncIndex", patch: { wasmFuncIndex: 3 } },
    { label: "specSha256", patch: { specSha256: "sha256:" + "ee".repeat(32) } },
    { label: "hintsSha256", patch: { hintsSha256: null } },
    { label: "contractSha256", patch: { contractSha256: null } },
    { label: "fragmentExits", patch: { fragmentExits: [0x109] } },
    { label: "callees_target", patch: { callees: [{ targetOffset: -0x140, edgeKind: "call", calleeKey: "sha256:" + "66".repeat(32) }] } },
    { label: "callees_edge", patch: { callees: [{ targetOffset: -0x120, edgeKind: "tail_jmp", calleeKey: "sha256:" + "66".repeat(32) }] } },
    { label: "vcSetSha256", patch: { vcSetSha256: "sha256:" + "dd".repeat(32) } },
    { label: "lowering", patch: { lowering: "x64-ir-v2" } },
    { label: "irSchema", patch: { irSchema: null } },
    { label: "solverMode", patch: { solverMode: "single" } },
    { label: "primarySolver", patch: { primarySolver: "bitwuzla" } },
    { label: "primarySolverVersion", patch: { primarySolverVersion: "Z3 version 5.4.2 - 64 bit" } },
    { label: "secondarySolver", patch: { secondarySolver: null } },
    { label: "secondarySolverVersion", patch: { secondarySolverVersion: "0.12.0" } },
    { label: "crosscheckEnabled", patch: { crosscheckEnabled: true } },
    { label: "timeoutMs", patch: { timeoutMs: 30_000 } },
    { label: "semanticsVersion", patch: { semanticsVersion: "sem-v2" } },
    { label: "proverVersion", patch: { proverVersion: "prove-v3" } },
    { label: "checkerVersion", patch: { checkerVersion: "gate0-v3" } },
  ];
  for (const m of mutations) {
    const mutatedKey = computeProofCacheKey({ ...base, ...m.patch });
    assert.notEqual(mutatedKey, baseKey, `mutating ${m.label} must invalidate cache key`);
  }

  // Default cache dir is outside the repository root and cap defaults to 100 MB
  assert.equal(PROVE_CACHE_DEFAULT_MAX_MB, 100);
  assert.equal(PROVE_CACHE_DEFAULT_MAX_BYTES, 100 * 1024 * 1024);
  const defDir = resolve(defaultProveCacheDir());
  assert.equal(defDir.startsWith(resolve(ROOT)), false, "default proof cache must live outside repo");
});

test("proof cache never stores or serves EMITTED, unfinished, non-PROVED, tampered, or symlinked entries", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-prove-cache-neg-"));
  try {
    const k = computeProofCacheKey(baseKeyInputs());
    const valid = makeValidRecord(k);
    assert.equal(isCacheableProofOutcome(valid), true);

    const rejectedCases: { name: string; rec: CachedProofRecord }[] = [
      { name: "EMITTED", rec: { ...valid, verdict: "EMITTED", solver: "none" } },
      { name: "UNKNOWN", rec: { ...valid, ok: false, verdict: "UNKNOWN", code: "prove-unknown" } },
      { name: "REFUTED", rec: { ...valid, ok: false, verdict: "REFUTED", code: "prove-refuted" } },
      { name: "VACUOUS", rec: { ...valid, ok: false, verdict: "VACUOUS", code: "prove-vacuous" } },
      { name: "solver_none_with_PROVED", rec: { ...valid, solver: "none" } },
      {
        name: "unfinished_timeout_vc",
        rec: {
          ...valid,
          vcs: [valid.vcs[0]!, { ...valid.vcs[1]!, status: "timeout" }],
        },
      },
      {
        name: "vacuous_non_vacuity",
        rec: {
          ...valid,
          vcs: [{ ...valid.vcs[0]!, status: "unsat" }, valid.vcs[1]!],
        },
      },
      { name: "empty_vcs", rec: { ...valid, vcs: [] } },
      { name: "empty_queries", rec: { ...valid, solved_queries: [] } },
      { name: "tampered_query_digest", rec: { ...valid, solved_query_set_sha256: "sha256:" + "00".repeat(32) } },
      {
        name: "disagreed_crosscheck",
        rec: { ...valid, crosscheck: { enabled: true, agreed: 1, disagreed: 1, ineligible: 0 } },
      },
      {
        name: "smt_only_upgraded_to_static_profile",
        rec: { ...valid, smt_only: true, profile: "zerolang-func-v2" },
      },
      {
        name: "non_smt_only_carrying_smt_only_profile",
        rec: { ...valid, smt_only: false, profile: "smt-only" },
      },
    ];
    for (const c of rejectedCases) {
      assert.equal(isCacheableProofOutcome(c.rec), false, `${c.name} must not be cacheable`);
      const wr = writeProofCacheEntry(tmpDir, k, c.rec);
      assert.equal(wr.stored, false, `${c.name} must not be written`);
    }
    assert.equal(readdirSync(tmpDir).length, 0);

    // Corrupted JSON and symlinked cache dir fail closed
    writeFileSync(join(tmpDir, k.slice(7) + ".json"), "{not-valid-json", "utf8");
    assert.equal(readProofCacheEntry(tmpDir, k), null);

    const linkPath = join(tmpdir(), `zerolang-cache-symlink-${String(process.pid)}-${String(Date.now())}`);
    try {
      symlinkSync(tmpDir, linkPath);
      const cleared = clearProofCache(linkPath);
      assert.equal(cleared.ok, false);
      if (!cleared.ok) assert.equal(cleared.code, "cache-dir-invalid");
      assert.equal(readProofCacheEntry(linkPath, k), null);
      assert.equal(writeProofCacheEntry(linkPath, k, valid).stored, false);
    } finally {
      try {
        unlinkSync(linkPath);
      } catch {
        // Already removed or never created
      }
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("proof cache enforces size cap with true LRU eviction and clearProofCache removes all entries", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-prove-cache-lru-"));
  try {
    const kA = computeProofCacheKey({ ...baseKeyInputs(), sliceLength: 1 });
    const kB = computeProofCacheKey({ ...baseKeyInputs(), sliceLength: 2 });
    const kC = computeProofCacheKey({ ...baseKeyInputs(), sliceLength: 3 });

    const pad = "x".repeat(2048);
    const recA = makeValidRecord(kA, pad);
    const recB = makeValidRecord(kB, pad);
    const recC = makeValidRecord(kC, pad);
    const singleSize = Buffer.byteLength(JSON.stringify(recA), "utf8");
    // Cap allows 2 entries, not 3
    const capBytes = Math.floor(singleSize * 2.5);

    // Write A at t=10000, B at t=20000
    assert.equal(writeProofCacheEntry(tmpDir, kA, recA, capBytes, () => 10_000).stored, true);
    assert.equal(writeProofCacheEntry(tmpDir, kB, recB, capBytes, () => 20_000).stored, true);

    // Touch A at t=30000 -> A becomes MRU, B is now LRU
    const hitA = readProofCacheEntry(tmpDir, kA, () => 30_000);
    assert.ok(hitA !== null);

    // Write C at t=40000 -> MUST evict B (LRU), keeping A and C within capBytes
    const wrC = writeProofCacheEntry(tmpDir, kC, recC, capBytes, () => 40_000);
    assert.equal(wrC.stored, true);
    assert.equal(wrC.evictedEntries, 1);
    assert.ok(wrC.totalBytes <= capBytes);

    assert.equal(readProofCacheEntry(tmpDir, kB), null, "LRU entry B must have been evicted");
    assert.ok(readProofCacheEntry(tmpDir, kA) !== null, "MRU entry A must survive");
    assert.ok(readProofCacheEntry(tmpDir, kC) !== null, "newly written entry C must survive");

    // Entry larger than capBytes is refused
    const oversized = writeProofCacheEntry(tmpDir, kB, recB, 100);
    assert.equal(oversized.stored, false);

    // clearProofCache wipes the remaining 2 entries
    const cleared = clearProofCache(tmpDir);
    assert.equal(cleared.ok, true);
    if (cleared.ok) {
      assert.equal(cleared.removedEntries, 2);
      assert.ok(cleared.freedBytes >= singleSize * 2);
    }
    assert.equal(readdirSync(tmpDir).length, 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("live CLI proof cache: hit skips solver, --no-cache bypasses, --solver none never caches, --clear-cache resets", () => {
  if (!HAS_Z3) {
    assert.equal(REQUIRE_Z3, false, "ZERO_REQUIRE_Z3=1 set but z3 missing");
    return;
  }

  const tmpCache = mkdtempSync(join(tmpdir(), "zerolang-prove-cache-cli-"));
  const tmpEmitted = mkdtempSync(join(tmpdir(), "zerolang-prove-cache-emit-"));
  try {
    const baseArgs = [
      "--experimental=prove",
      "prove",
      "--hex",
      join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
      "--spec",
      join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
      "--hints",
      join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
    ];

    // 1. Cold run: miss -> stores entry
    const r1 = runZeroCli(baseArgs);
    assert.equal(r1.status, 0, r1.stderr);
    const j1 = JSON.parse(r1.stdout) as {
      ok: boolean;
      verdict: string;
      solved_query_set_sha256: string;
      cache: { enabled: boolean; hit: boolean; key: string | null };
    };
    assert.equal(j1.ok, true);
    assert.equal(j1.verdict, "PROVED");
    assert.equal(j1.cache.enabled, true);
    assert.equal(j1.cache.hit, false);
    assert.ok(j1.cache.key !== null);
    assert.equal(readdirSync(tmpCache).length, 1);

    // 2. Warm run: cache HIT -> identical verdict and evidence digest
    const tHit0 = performance.now();
    const r2 = runZeroCli(baseArgs);
    const hitMs = performance.now() - tHit0;
    assert.equal(r2.status, 0, r2.stderr);
    const j2 = JSON.parse(r2.stdout) as typeof j1;
    assert.equal(j2.verdict, "PROVED");
    assert.equal(j2.cache.enabled, true);
    assert.equal(j2.cache.hit, true);
    assert.equal(j2.cache.key, j1.cache.key);
    assert.equal(j2.solved_query_set_sha256, j1.solved_query_set_sha256);
    assert.ok(hitMs < 15_000);

    // 3. --no-cache bypasses cache cleanly
    const rNoCache = runZeroCli([...baseArgs, "--no-cache"]);
    assert.equal(rNoCache.status, 0, rNoCache.stderr);
    const jNoCache = JSON.parse(rNoCache.stdout) as typeof j1;
    assert.equal(jNoCache.cache.enabled, false);
    assert.equal(jNoCache.cache.hit, false);

    // 4. --solver none (EMITTED) MUST NEVER populate cache
    const rEmit = runZeroCli(
      [
        "--experimental=prove",
        "prove",
        "--hex",
        join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
        "--spec",
        join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
        "--hints",
        join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
        "--solver",
        "none",
        "--cache-dir",
        tmpEmitted,
      ],
      30_000,
    );
    assert.equal(rEmit.status, 1, rEmit.stderr);
    assert.equal(readdirSync(tmpEmitted).length, 0, "--solver none UNPROVED must never be cached");

    // 5. wasm32 prove caches with resolved wasm function index and hits on second run
    const wasmArgs = [
      "--experimental=prove",
      "prove",
      "--target",
      "wasm32",
      "--wasm",
      join(ROOT, "examples/ocean-wasm/ocean.wasm"),
      "--func",
      "buffer_table_ptr",
      "--spec",
      join(ROOT, "examples/ocean-wasm/specs/buffer_table_ptr.spec.json"),
      "--solver",
      "z3",
      "--cache-dir",
      tmpCache,
    ];
    const rw1 = runZeroCli(wasmArgs);
    assert.equal(rw1.status, 0, rw1.stderr);
    const jw1 = JSON.parse(rw1.stdout) as typeof j1;
    assert.equal(jw1.cache.hit, false);
    const rw2 = runZeroCli(wasmArgs);
    assert.equal(rw2.status, 0, rw2.stderr);
    const jw2 = JSON.parse(rw2.stdout) as typeof j1;
    assert.equal(jw2.cache.hit, true);
    assert.equal(jw2.cache.key, jw1.cache.key);

    // 6. --clear-cache removes both cache entries while leaving unrelated .json files untouched
    writeFileSync(join(tmpCache, "unrelated.json"), '{"keep":true}\n', "utf8");
    const rClear = runZeroCli(["--experimental=prove", "prove", "--clear-cache", "--cache-dir", tmpCache], 30_000);
    assert.equal(rClear.status, 0, rClear.stderr);
    const jClear = JSON.parse(rClear.stdout) as { ok: boolean; action: string; removed_entries: number; freed_bytes: number };
    assert.equal(jClear.ok, true);
    assert.equal(jClear.action, "clear-cache");
    assert.equal(jClear.removed_entries, 2);
    assert.ok(jClear.freed_bytes > 0);
    assert.deepEqual(readdirSync(tmpCache), ["unrelated.json"]);

    const rAfterClear = runZeroCli(baseArgs);
    assert.equal(rAfterClear.status, 0, rAfterClear.stderr);
    const jAfterClear = JSON.parse(rAfterClear.stdout) as typeof j1;
    assert.equal(jAfterClear.cache.hit, false);

    // 7. PR #699 Security Review regression: --smt-only vs full-verify cache isolation & exact profile replay
    const tmpSmtOnly = mkdtempSync(join(tmpdir(), "zerolang-prove-cache-smtonly-"));
    const tmpFullFirst = mkdtempSync(join(tmpdir(), "zerolang-prove-cache-fullfirst-"));
    try {
      const fullOnlyArgs = [
        "--experimental=prove",
        "prove",
        "--hex",
        join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
        "--spec",
        join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
        "--hints",
        join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
        "--solver",
        "z3",
        "--cache-dir",
        tmpSmtOnly,
      ];
      const smtOnlyArgs = [...fullOnlyArgs, "--smt-only"];

      // 7a. Cold vs warm --smt-only receipts must be identical (modulo cache.hit) with profile === "smt-only"
      const rSmtCold = runZeroCli(smtOnlyArgs);
      assert.equal(rSmtCold.status, 0, rSmtCold.stderr);
      const jSmtCold = JSON.parse(rSmtCold.stdout) as Record<string, unknown>;
      assert.equal(jSmtCold["profile"], "smt-only");
      assert.equal((jSmtCold["cache"] as { hit: boolean }).hit, false);

      const rSmtWarm = runZeroCli(smtOnlyArgs);
      assert.equal(rSmtWarm.status, 0, rSmtWarm.stderr);
      const jSmtWarm = JSON.parse(rSmtWarm.stdout) as Record<string, unknown>;
      assert.equal(jSmtWarm["profile"], "smt-only");
      assert.equal((jSmtWarm["cache"] as { hit: boolean }).hit, true);
      // Cache hits intentionally never mint a fresh evaluator HMAC seal (`seal: null`).
      assert.equal(jSmtWarm["seal"], null);
      assert.deepEqual(
        { ...jSmtWarm, cache: { ...(jSmtWarm["cache"] as object), hit: false }, seal: jSmtCold["seal"] },
        jSmtCold,
        "warm --smt-only receipt must match cold --smt-only receipt verbatim (modulo cache.hit and seal)",
      );

      // 7b. A full-verify run against the same cache dir MUST NOT hit the cached --smt-only entry
      const rFullAfterSmt = runZeroCli(fullOnlyArgs);
      assert.equal(rFullAfterSmt.status, 0, rFullAfterSmt.stderr);
      const jFullAfterSmt = JSON.parse(rFullAfterSmt.stdout) as Record<string, unknown>;
      assert.equal(jFullAfterSmt["profile"], "zerolang-func-v2");
      assert.equal((jFullAfterSmt["cache"] as { hit: boolean }).hit, false);
      assert.notEqual(
        (jFullAfterSmt["cache"] as { key: string }).key,
        (jSmtCold["cache"] as { key: string }).key,
      );

      // 7c. Reverse: an --smt-only run MUST NOT hit a cached full-verify entry
      const fullFirstArgs = [
        "--experimental=prove",
        "prove",
        "--hex",
        join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
        "--spec",
        join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
        "--hints",
        join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
        "--solver",
        "z3",
        "--cache-dir",
        tmpFullFirst,
      ];
      const rFullFirst = runZeroCli(fullFirstArgs);
      assert.equal(rFullFirst.status, 0, rFullFirst.stderr);
      const jFullFirst = JSON.parse(rFullFirst.stdout) as Record<string, unknown>;
      assert.equal(jFullFirst["profile"], "zerolang-func-v2");
      assert.equal((jFullFirst["cache"] as { hit: boolean }).hit, false);

      const rSmtAfterFull = runZeroCli([...fullFirstArgs, "--smt-only"]);
      assert.equal(rSmtAfterFull.status, 0, rSmtAfterFull.stderr);
      const jSmtAfterFull = JSON.parse(rSmtAfterFull.stdout) as Record<string, unknown>;
      assert.equal(jSmtAfterFull["profile"], "smt-only");
      assert.equal((jSmtAfterFull["cache"] as { hit: boolean }).hit, false);
    } finally {
      rmSync(tmpSmtOnly, { recursive: true, force: true });
      rmSync(tmpFullFirst, { recursive: true, force: true });
    }
  } finally {
    rmSync(tmpCache, { recursive: true, force: true });
    rmSync(tmpEmitted, { recursive: true, force: true });
  }
});
