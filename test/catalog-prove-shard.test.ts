import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  CATALOG_PROVE_KNOWN_FAILING_SCHEMA,
  CATALOG_PROVE_SHARD_SCHEMA,
  buildProveCliArgs,
  classifyNonProvedReceiptVerdict,
  computeRetryRlimit,
  computeRetryTimeoutMs,
  discoverCatalogProofObligations,
  evaluateShardOutcomes,
  hasGenuineVcTimeout,
  isResourceExhaustionUnknown,
  parseKnownFailingLedger,
  reconcileCatalogInventory,
  reconcileObligationShards,
  runCatalogProveShard,
  sha256File,
  shardObligations,
  type CatalogProveShardReport,
  type KnownFailingEntry,
} from "../scripts/catalog-prove-shard.ts";
import { asObj, parseJson } from "../src/catalog/json.ts";
import { MAX_SOLVER_RLIMIT } from "../src/experimental/prove/solver.ts";
import { computeBundleDigest } from "../src/catalog/validate.ts";
import { ROOT, copyCatalogBundle } from "./harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

test("catalog obligation discovery covers every spec.json bundle and reconciles disjointly across shards", () => {
  const all = discoverCatalogProofObligations();
  assert.ok(all.length >= 124, `expected >= 124 catalog proof obligations, got ${String(all.length)}`);

  const targets = new Set(all.map((o) => o.target));
  assert.equal(targets.has("linux-x86_64"), true);
  assert.equal(targets.has("linux-aarch64"), true);
  assert.equal(targets.has("wasm32-core"), true);
  assert.equal(targets.has("wasm32-browser-threads"), true);

  for (const shards of [1, 2, 3, 4, 8]) {
    const rec = reconcileObligationShards(all, shards);
    assert.equal(rec.ok, true, rec.ok ? "" : rec.message);
    if (rec.ok) assert.equal(rec.total, all.length);

    const seen: string[] = [];
    for (let s = 1; s <= shards; s++) {
      const slice = shardObligations(all, s, shards);
      assert.ok(slice.length > 0);
      for (const ob of slice) seen.push(ob.obligationId);
    }
    assert.equal(new Set(seen).size, all.length);
    assert.deepEqual([...seen].sort(), all.map((o) => o.obligationId));
  }
});

test("catalog obligation sharding refuses out-of-range shards, empty shards, and tampered bundle seals", () => {
  const all = discoverCatalogProofObligations();
  assert.throws(() => shardObligations(all, 0, 4), /not a valid shard/);
  assert.throws(() => shardObligations(all, 5, 4), /not a valid shard/);
  assert.throws(() => shardObligations(all, 1, 0), /not a valid shard/);
  assert.throws(() => shardObligations(all.slice(0, 2), 3, 3), /zero obligations/);

  const badRec = reconcileObligationShards(all.slice(0, 2), 3);
  assert.equal(badRec.ok, false);

  const emptyRec = reconcileObligationShards([], 1);
  assert.equal(emptyRec.ok, false);

  // Negative: 1-byte tamper in sealed hex fails discovery closed before proving.
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-prove-tamper-"));
  try {
    const dst = join(tmp, "math", "rotl_u64@0.0.0");
    mkdirSync(join(tmp, "math"), { recursive: true });
    copyCatalogBundle(join(ROOT, "catalog/math/rotl_u64@0.0.0/x86_64"), dst);
    const hexFile = join(dst, "x86_64", "code.hex");
    writeFileSync(hexFile, readFileSync(hexFile, "utf8") + "\n; tamper\n", "utf8");
    assert.throws(() => discoverCatalogProofObligations(tmp, tmp), /failed validation/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog-prove-shard fails closed when z3 is absent from PATH under ZERO_REQUIRE_Z3=1", () => {
  const emptyBin = mkdtempSync(join(tmpdir(), "zl-cat-prove-noz3-"));
  try {
    const res = spawnSync(
      process.execPath,
      ["scripts/catalog-prove-shard.ts", "--shard", "1", "--shards", "4", "--json"],
      {
        cwd: ROOT,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: emptyBin,
          ZERO_REQUIRE_Z3: "1",
        },
      },
    );
    assert.equal(res.status, 1, `expected exit 1 without z3, got ${String(res.status)}: ${res.stdout}${res.stderr}`);
    assert.match(res.stderr, /z3 is missing/i);
  } finally {
    rmSync(emptyBin, { recursive: true, force: true });
  }
});

test(
  "catalog-prove-shard proves x86-64, aarch64, and wasm32 bundles live under Z3 and fails closed on refuted spec",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");
    const tmp = mkdtempSync(join(tmpdir(), "zl-cat-prove-live-"));
    try {
      const miniCat = join(tmp, "catalog");
      const picks: readonly [string, string, string][] = [
        ["math", "x86_64", "rotl_u64@0.0.0"],
        ["math", "arm64", "rotl_u64@0.0.0"],
        ["math", "wasm32", "sat_add_u64@0.0.0"],
      ];
      for (const [area, arch, b] of picks) {
        mkdirSync(join(miniCat, area, arch), { recursive: true });
        copyCatalogBundle(join(ROOT, "catalog", area, arch, b), join(miniCat, area, arch, b));
      }

      const okRes = spawnSync(
        process.execPath,
        [
          "scripts/catalog-prove-shard.ts",
          "--catalog-dir",
          miniCat,
          "--shard",
          "1",
          "--shards",
          "1",
          "--no-cache",
          "--json",
        ],
        {
          cwd: ROOT,
          encoding: "utf8",
          env: { ...process.env, ZERO_REQUIRE_Z3: "1" },
        },
      );
      assert.equal(okRes.status, 0, `expected exit 0: ${okRes.stdout}${okRes.stderr}`);
      const rep = JSON.parse(okRes.stdout) as CatalogProveShardReport;
      assert.equal(rep.schema, CATALOG_PROVE_SHARD_SCHEMA);
      assert.equal(rep.ok, true);
      assert.equal(rep.totalObligations, 3);
      assert.equal(rep.shardObligations, 3);
      assert.equal(rep.proved, 3);
      assert.equal(rep.failed, 0);
      for (const r of rep.results) {
        assert.equal(r.ok, true);
        assert.equal(r.verdict, "PROVED");
      }

      // Negative: corrupt spec.json (and re-seal manifest) so Z3 refutes the bundle and shard exits 1.
      const badCat = join(tmp, "bad-catalog");
      mkdirSync(join(badCat, "math"), { recursive: true });
      const badDir = join(badCat, "math", "rotl_u64@0.0.0");
      copyCatalogBundle(join(ROOT, "catalog/math/rotl_u64@0.0.0/x86_64"), badDir);
      const specPath = join(badDir, "spec.json");
      const origSpec = readFileSync(specPath, "utf8");
      const brokenSpec = origSpec.replace('"op": "shl"', '"op": "lshr"');
      assert.notEqual(brokenSpec, origSpec, "spec mutation must change spec.json");
      writeFileSync(specPath, brokenSpec, "utf8");

      // Re-seal manifest.json with the mutated spec so validation passes and Z3 catches the wrong postcondition.
      const manifestPath = join(badDir, "manifest.json");
      const m = JSON.parse(readFileSync(manifestPath, "utf8")) as {
        files: Record<string, string>;
        bundle_digest: string;
      };
      m.files["spec.json"] = "sha256:" + createHash("sha256").update(readFileSync(specPath)).digest("hex");
      m.bundle_digest = computeBundleDigest(
        Object.entries(m.files).map(([path, sha256]) => ({ path, sha256 })),
        "routine",
      );
      writeFileSync(manifestPath, JSON.stringify(m, null, 2) + "\n", "utf8");

      const badRes = spawnSync(
        process.execPath,
        [
          "scripts/catalog-prove-shard.ts",
          "--catalog-dir",
          badCat,
          "--shard",
          "1",
          "--shards",
          "1",
          "--no-cache",
          "--json",
        ],
        {
          cwd: ROOT,
          encoding: "utf8",
          env: { ...process.env, ZERO_REQUIRE_Z3: "1" },
        },
      );
      assert.equal(badRes.status, 1, `expected exit 1 on refuted spec: ${badRes.stdout}${badRes.stderr}`);
      const badRep = JSON.parse(badRes.stdout) as CatalogProveShardReport;
      assert.equal(badRep.ok, false);
      assert.equal(badRep.proved, 0);
      assert.equal(badRep.failed, 1);
      assert.equal(badRep.results[0]?.verdict, "REFUTED");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  },
);

test("reconcileCatalogInventory matches live catalog and fails closed on orphan or missing spec.json", () => {
  const all = discoverCatalogProofObligations();
  const liveInv = reconcileCatalogInventory(all);
  assert.equal(liveInv.ok, true, liveInv.ok ? "" : liveInv.message);
  if (liveInv.ok) {
    assert.equal(liveInv.discoveredObligations, all.length);
    assert.equal(liveInv.manifestSpecEntries, all.length);
    assert.ok(liveInv.diskSpecFiles > 0);
  }

  // Negative 1: orphan unsealed spec.json on disk must fail inventory reconciliation.
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-prove-inv-"));
  try {
    const okDst = join(tmp, "math", "rotl_u64@0.0.0");
    mkdirSync(join(tmp, "math"), { recursive: true });
    copyCatalogBundle(join(ROOT, "catalog/math/rotl_u64@0.0.0/x86_64"), okDst);

    const okObls = discoverCatalogProofObligations(tmp, tmp);
    assert.equal(okObls.length, 1);
    const okInv = reconcileCatalogInventory(okObls, tmp, tmp);
    assert.equal(okInv.ok, true);

    const orphanDir = join(tmp, "orphan", "unsealed@0.0.0");
    mkdirSync(orphanDir, { recursive: true });
    writeFileSync(join(orphanDir, "spec.json"), '{"schema":"zerolang-spec-v1","ensures":[]}\n', "utf8");
    const badInv = reconcileCatalogInventory(okObls, tmp, tmp);
    assert.equal(badInv.ok, false);
    if (!badInv.ok) {
      assert.match(badInv.message, /unsealed or orphaned spec\.json/);
    }

    // Negative 2: manifest declaring spec.json whose file was removed must throw during discovery.
    rmSync(join(okDst, "spec.json"));
    assert.throws(() => discoverCatalogProofObligations(tmp, tmp), /manifest declares spec\.json, but file is missing/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog-prove-shard --list flushes every obligation line cleanly over a pipe", () => {
  const all = discoverCatalogProofObligations();
  const res = spawnSync(
    process.execPath,
    ["scripts/catalog-prove-shard.ts", "--list", "--shard", "1", "--shards", "1"],
    {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    },
  );
  assert.equal(res.status, 0, `expected exit 0 from --list: ${res.stderr}`);
  const lines = res.stdout.trimEnd().split("\n");
  assert.equal(lines.length, all.length, `piped --list truncated output: got ${String(lines.length)}, expected ${String(all.length)}`);
  assert.equal(lines[0], all[0]!.obligationId);
  assert.equal(lines[lines.length - 1], all[all.length - 1]!.obligationId);
});

test("known-failing ledger validates checked-in file and enforces verdict+hash-pinned shrink-only rules", () => {
  const all = discoverCatalogProofObligations();
  const allIds = new Set(all.map((o) => o.obligationId));
  const obMap = new Map(all.map((o) => [o.obligationId, o]));
  const rawCheckedIn = readFileSync(join(ROOT, "scripts/catalog-prove-known-failing.json"), "utf8");
  const checkedIn = parseKnownFailingLedger(rawCheckedIn, allIds);
  assert.equal(checkedIn.ok, true, checkedIn.ok ? "" : checkedIn.message);
  if (checkedIn.ok) {
    // Every checked-in entry must match the live code.hex and spec.json SHA-256 on disk.
    for (const e of checkedIn.ledger.entries) {
      const ob = obMap.get(e.id);
      assert.ok(ob !== undefined, `missing obligation ${e.id}`);
      const bdir = join(ROOT, ob.bundleDir);
      assert.equal(e.codeSha256, sha256File(join(bdir, ob.codeHexRel)), `codeSha256 mismatch for ${e.id}`);
      assert.equal(e.specSha256, sha256File(join(bdir, ob.specRel)), `specSha256 mismatch for ${e.id}`);
    }
  }

  const fakeHashA = "sha256:" + "a".repeat(64);
  const fakeHashB = "sha256:" + "b".repeat(64);
  const fakeHashC = "sha256:" + "c".repeat(64);
  const mkEntry = (id: string, allowedVerdict = "UNKNOWN") => ({
    id,
    allowedVerdict,
    codeSha256: fakeHashA,
    specSha256: fakeHashB,
    reason: "test",
  });

  // Negative: stale ID, duplicate ID, unsorted IDs, forbidden verdicts (REFUTED/VACUOUS/ERROR), bad hashes.
  const stale = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [mkEntry("no/such@0.0.0:linux-x86_64")] }),
    allIds,
  );
  assert.equal(stale.ok, false);

  const idA = all[0]!.obligationId;
  const idB = all[1]!.obligationId;
  const unsorted = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [mkEntry(idB), mkEntry(idA)] }),
    allIds,
  );
  assert.equal(unsorted.ok, false);

  const dup = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [mkEntry(idA), mkEntry(idA)] }),
    allIds,
  );
  assert.equal(dup.ok, false);

  for (const badVerdict of ["REFUTED", "VACUOUS", "ERROR", "PROVED"]) {
    const res = parseKnownFailingLedger(
      JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [mkEntry(idA, badVerdict)] }),
      allIds,
    );
    assert.equal(res.ok, false, `expected parseKnownFailingLedger to reject allowedVerdict=${badVerdict}`);
  }

  const missingHash = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [{ id: idA, allowedVerdict: "UNKNOWN", reason: "test" }] }),
    allIds,
  );
  assert.equal(missingHash.ok, false);

  // Outcome evaluation: exact UNKNOWN + matching hashes passes; REFUTED/ERROR/VACUOUS/hash-drift ALL FAIL!
  const kfMap = new Map<string, KnownFailingEntry>([
    [
      idA,
      { id: idA, allowedVerdict: "UNKNOWN", codeSha256: fakeHashA, specSha256: fakeHashB, reason: "test" },
    ],
  ]);
  const knownOnly = evaluateShardOutcomes(
    [
      {
        obligationId: idA,
        target: "linux-x86_64",
        ok: false,
        verdict: "UNKNOWN",
        elapsedMs: 1,
        message: "rlimit",
        codeSha256: fakeHashA,
        specSha256: fakeHashB,
      },
      { obligationId: idB, target: "linux-x86_64", ok: true, verdict: "PROVED", elapsedMs: 1, message: null },
    ],
    kfMap,
  );
  assert.equal(knownOnly.ok, true);
  assert.equal(knownOnly.knownFailed, 1);
  assert.equal(knownOnly.unexpectedFailed, 0);

  // Listed ID returning REFUTED MUST FAIL!
  const listedRefuted = evaluateShardOutcomes(
    [
      {
        obligationId: idA,
        target: "linux-x86_64",
        ok: false,
        verdict: "REFUTED",
        elapsedMs: 1,
        message: "counterexample",
        codeSha256: fakeHashA,
        specSha256: fakeHashB,
      },
    ],
    kfMap,
  );
  assert.equal(listedRefuted.ok, false, "listed ID returning REFUTED must fail the gate");
  assert.equal(listedRefuted.knownFailed, 0);
  assert.equal(listedRefuted.unexpectedFailed, 1);

  // Listed ID returning ERROR MUST FAIL!
  const listedError = evaluateShardOutcomes(
    [
      {
        obligationId: idA,
        target: "linux-x86_64",
        ok: false,
        verdict: "ERROR",
        elapsedMs: 1,
        message: "runner error",
        codeSha256: fakeHashA,
        specSha256: fakeHashB,
      },
    ],
    kfMap,
  );
  assert.equal(listedError.ok, false, "listed ID returning ERROR must fail the gate");
  assert.equal(listedError.knownFailed, 0);
  assert.equal(listedError.unexpectedFailed, 1);

  // Listed ID returning VACUOUS MUST FAIL!
  const listedVacuous = evaluateShardOutcomes(
    [
      {
        obligationId: idA,
        target: "linux-x86_64",
        ok: false,
        verdict: "VACUOUS",
        elapsedMs: 1,
        message: "vacuous",
        codeSha256: fakeHashA,
        specSha256: fakeHashB,
      },
    ],
    kfMap,
  );
  assert.equal(listedVacuous.ok, false, "listed ID returning VACUOUS must fail the gate");
  assert.equal(listedVacuous.knownFailed, 0);
  assert.equal(listedVacuous.unexpectedFailed, 1);

  // Listed ID returning UNKNOWN after code change (codeSha256 drift) MUST FAIL!
  const codeChanged = evaluateShardOutcomes(
    [
      {
        obligationId: idA,
        target: "linux-x86_64",
        ok: false,
        verdict: "UNKNOWN",
        elapsedMs: 1,
        message: "rlimit",
        codeSha256: fakeHashC,
        specSha256: fakeHashB,
      },
    ],
    kfMap,
  );
  assert.equal(codeChanged.ok, false, "editing code.hex of a listed routine must drop its exemption");
  assert.equal(codeChanged.unexpectedFailed, 1);

  // Listed ID returning UNKNOWN after spec change (specSha256 drift) MUST FAIL!
  const specChanged = evaluateShardOutcomes(
    [
      {
        obligationId: idA,
        target: "linux-x86_64",
        ok: false,
        verdict: "UNKNOWN",
        elapsedMs: 1,
        message: "rlimit",
        codeSha256: fakeHashA,
        specSha256: fakeHashC,
      },
    ],
    kfMap,
  );
  assert.equal(specChanged.ok, false, "editing spec.json of a listed routine must drop its exemption");
  assert.equal(specChanged.unexpectedFailed, 1);

  const unexpectedFail = evaluateShardOutcomes(
    [{ obligationId: idB, target: "linux-x86_64", ok: false, verdict: "REFUTED", elapsedMs: 1, message: "bad" }],
    kfMap,
  );
  assert.equal(unexpectedFail.ok, false);
  assert.equal(unexpectedFail.unexpectedFailed, 1);

  const shrinkRequired = evaluateShardOutcomes(
    [{ obligationId: idA, target: "linux-x86_64", ok: true, verdict: "PROVED", elapsedMs: 1, message: null }],
    kfMap,
  );
  assert.equal(shrinkRequired.ok, false);
  assert.deepEqual(shrinkRequired.unexpectedlyProved, [idA]);
});

test("deterministic retry classifier handles rlimit exhaustion, cancelled siblings, genuine timeouts, and --timeout-ms/--seed CLI args", () => {
  const mustObj = (o: unknown) => {
    const p = parseJson(JSON.stringify(o));
    assert.equal(p.ok, true);
    const obj = p.ok ? asObj(p.value) : null;
    assert.ok(obj !== null);
    return obj;
  };

  // Positive: pure rlimit exhaustion on proof VC (even after an earlier reduced_part fell back to fallback_original).
  const exhausted = mustObj({
    verdict: "UNKNOWN",
    vcs: [
      { name: "vc_non_vacuity", kind: "non_vacuity", status: "sat" },
      { name: "vc_entry", kind: "proof", status: "unsat" },
      { name: "vc_loop", kind: "proof", status: "unknown" },
    ],
    solved_queries: [
      { vc_name: "vc_non_vacuity", role: "non_vacuity", status: "sat", steps: 42 },
      { vc_name: "vc_entry", role: "original", status: "unsat", steps: 500 },
      { vc_name: "vc_loop", role: "reduced_part", status: "unknown", steps: 1000 },
      { vc_name: "vc_loop", role: "fallback_original", status: "unknown", steps: 100_000_460 },
    ],
  });
  assert.equal(isResourceExhaustionUnknown(exhausted, 100_000_000), true);

  // Positive 2: rlimit-exhausted VC cancels parallel sibling VCs via waveAbort
  // (sibling settles as timeout with cancellation detail or undispatched pre-abort skip).
  const exhaustedWithCancelledSiblings = mustObj({
    verdict: "UNKNOWN",
    vcs: [
      { name: "vc_non_vacuity", kind: "non_vacuity", status: "sat" },
      { name: "vc_a", kind: "proof", status: "unknown" },
      { name: "vc_b_inflight", kind: "proof", status: "timeout" },
      { name: "vc_c_queued", kind: "proof", status: "timeout" },
      { name: "vc_d_preabort", kind: "proof", status: "timeout" },
    ],
    solved_queries: [
      { vc_name: "vc_non_vacuity", role: "non_vacuity", status: "sat", steps: 42 },
      { vc_name: "vc_a", role: "original", status: "unknown", steps: 100_000_460, detail: "z3 rlimit (100000000) exhausted at 100000460 steps" },
      { vc_name: "vc_b_inflight", role: "original", status: "timeout", detail: "z3 cancelled" },
      { vc_name: "vc_c_queued", role: "original", status: "timeout", detail: "z3 cancelled while queued" },
    ],
  });
  assert.equal(
    isResourceExhaustionUnknown(exhaustedWithCancelledSiblings, 100_000_000),
    true,
    "cancelled parallel siblings must not suppress rlimit-exhaustion retry",
  );

  // Negative 0: cancelled sibling VCs alone with no rlimit-exhausted VC must NOT retry.
  assert.equal(
    isResourceExhaustionUnknown(
      mustObj({
        verdict: "UNKNOWN",
        vcs: [{ name: "vc_b", kind: "proof", status: "timeout" }],
        solved_queries: [{ vc_name: "vc_b", role: "original", status: "timeout", detail: "z3 cancelled" }],
      }),
      100_000_000,
    ),
    false,
  );

  // Negative 1: genuine incompleteness (steps < rlimit) must NOT retry.
  const incomplete = mustObj({
    verdict: "UNKNOWN",
    vcs: [
      { name: "vc_non_vacuity", kind: "non_vacuity", status: "sat" },
      { name: "vc_loop", kind: "proof", status: "unknown" },
    ],
    solved_queries: [
      { vc_name: "vc_loop", role: "original", status: "unknown", steps: 12_345 },
    ],
  });
  assert.equal(isResourceExhaustionUnknown(incomplete, 100_000_000), false);

  // Negative 2: REFUTED, TIMEOUT, ERROR, or mixed sat+unknown must NEVER retry.
  assert.equal(
    isResourceExhaustionUnknown(
      mustObj({
        verdict: "REFUTED",
        vcs: [{ name: "vc_loop", kind: "proof", status: "sat" }],
        solved_queries: [{ vc_name: "vc_loop", role: "original", status: "sat", steps: 100_000_500 }],
      }),
      100_000_000,
    ),
    false,
  );
  assert.equal(
    isResourceExhaustionUnknown(
      mustObj({
        verdict: "UNKNOWN",
        vcs: [
          { name: "vc_a", kind: "proof", status: "unknown" },
          { name: "vc_b", kind: "proof", status: "timeout" },
        ],
        solved_queries: [
          { vc_name: "vc_a", role: "original", status: "unknown", steps: 100_000_500 },
          { vc_name: "vc_b", role: "original", status: "timeout", steps: null, detail: "z3 timed out after 300000ms" },
        ],
      }),
      100_000_000,
    ),
    false,
  );
  assert.equal(
    isResourceExhaustionUnknown(
      mustObj({
        verdict: "UNKNOWN",
        vcs: [
          { name: "vc_non_vacuity", kind: "non_vacuity", status: "unknown" },
          { name: "vc_loop", kind: "proof", status: "unknown" },
        ],
        solved_queries: [{ vc_name: "vc_loop", role: "original", status: "unknown", steps: 100_000_500 }],
      }),
      100_000_000,
    ),
    false,
  );

  // Retry rlimit computation.
  assert.equal(computeRetryRlimit(100_000_000), 400_000_000);
  assert.equal(computeRetryRlimit(100_000_000, 0), null);
  assert.equal(computeRetryRlimit(MAX_SOLVER_RLIMIT), null);
  assert.equal(computeRetryRlimit(undefined), null);
  assert.equal(computeRetryTimeoutMs(60_000, 100_000_000, 400_000_000), 180_000);
  assert.equal(computeRetryTimeoutMs(60_000, 100_000_000, 200_000_000), 120_000);
  assert.equal(computeRetryTimeoutMs(60_000, 100_000_000, 100_000_000), 60_000);
  assert.equal(computeRetryTimeoutMs(60_000, undefined, 400_000_000), 60_000);

  // hasGenuineVcTimeout: genuine wall timeout returns true; waveAbort sibling cancellation returns false.
  assert.equal(
    hasGenuineVcTimeout(
      mustObj({
        verdict: "UNKNOWN",
        vcs: [{ name: "vc_a", kind: "proof", status: "timeout" }],
        solved_queries: [{ vc_name: "vc_a", role: "original", status: "timeout", detail: "z3 timed out after 60000ms" }],
      }),
    ),
    true,
  );
  assert.equal(hasGenuineVcTimeout(exhaustedWithCancelledSiblings), false);

  // Soundness guard: a REFUTED receipt with a genuinely timed-out sibling VC MUST remain REFUTED (never masked as TIMEOUT!).
  const refutedWithTimedOutSibling = mustObj({
    verdict: "REFUTED",
    vcs: [
      { name: "vc_bad", kind: "proof", status: "sat" },
      { name: "vc_slow", kind: "proof", status: "timeout" },
    ],
    solved_queries: [
      { vc_name: "vc_bad", role: "original", status: "sat", steps: 100 },
      { vc_name: "vc_slow", role: "original", status: "timeout", detail: "z3 timed out after 60000ms" },
    ],
  });
  assert.equal(
    classifyNonProvedReceiptVerdict(refutedWithTimedOutSibling, "REFUTED", 65_000, 60_000),
    "REFUTED",
    "REFUTED receipt must never be converted to TIMEOUT even when a sibling VC timed out or wall budget elapsed",
  );
  assert.equal(
    classifyNonProvedReceiptVerdict(refutedWithTimedOutSibling, "VACUOUS", 65_000, 60_000),
    "VACUOUS",
  );
  assert.equal(
    classifyNonProvedReceiptVerdict(refutedWithTimedOutSibling, "UNKNOWN", 10_000, 60_000),
    "TIMEOUT",
  );

  // buildProveCliArgs: passes --rlimit, --timeout-ms, and --seed when provided.
  const all = discoverCatalogProofObligations();
  const sample = all.find((o) => o.target === "linux-x86_64");
  assert.ok(sample !== undefined);
  const withRlimit = buildProveCliArgs(sample, { root: ROOT, rlimit: 100_000_000, timeoutMs: 60_000, seed: 2, noCache: true });
  assert.equal(withRlimit.includes("--rlimit"), true);
  assert.equal(withRlimit.includes("--timeout-ms"), true, "per-obligation --timeout-ms must always be passed");
  assert.equal(withRlimit.includes("--seed"), true);
  assert.equal(withRlimit[withRlimit.indexOf("--seed") + 1], "2");
  const withoutRlimit = buildProveCliArgs(sample, { root: ROOT, timeoutMs: 60_000, noCache: true });
  assert.equal(withoutRlimit.includes("--timeout-ms"), true);
});

test(
  "runCatalogProveShard enforces per-obligation timeout as TIMEOUT and retries UNKNOWN/TIMEOUT with fresh seeds",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-cat-prove-retry-"));
    try {
      const dst = join(tmp, "math", "rotl_u64@0.0.0");
      mkdirSync(join(tmp, "math"), { recursive: true });
      copyCatalogBundle(join(ROOT, "catalog/math/rotl_u64@0.0.0/x86_64"), dst);

      // 1. With rlimit=5_000 and maxRetries=0, Z3 exhausts rlimit -> UNKNOWN must fail closed!
      const failed = runCatalogProveShard({
        catalogDir: tmp,
        repoRoot: ROOT,
        shard: 1,
        shards: 1,
        rlimit: 5_000,
        retryRlimit: 0,
        maxRetries: 0,
        noCache: true,
        requireZ3: true,
      });
      assert.equal(failed.ok, false, "rlimit-exhausted UNKNOWN must never be counted as PROVED");
      assert.equal(failed.proved, 0);
      assert.equal(failed.results[0]?.verdict, "UNKNOWN");
      assert.equal(failed.results[0]?.retriedWithRlimit, undefined);

      // 2. With rlimit=5_000 and retryRlimit=10_000_000, fresh-seed + higher-rlimit retry proves deterministically!
      const retried = runCatalogProveShard({
        catalogDir: tmp,
        repoRoot: ROOT,
        shard: 1,
        shards: 1,
        rlimit: 5_000,
        retryRlimit: 10_000_000,
        maxRetries: 2,
        noCache: true,
        requireZ3: true,
      });
      assert.equal(retried.ok, true, "retry should prove after rlimit=5000 exhaustion");
      assert.equal(retried.proved, 1);
      assert.equal(retried.results[0]?.verdict, "PROVED");
      assert.equal(retried.results[0]?.retriedWithRlimit, 10_000_000);
      assert.deepEqual(retried.results[0]?.seedsTried, [0, 1]);

      // 3. Negative control: if bounded fresh-seed retries STILL exhaust rlimit (5_000 -> 6_000), UNKNOWN stays failed!
      const stillUnknown = runCatalogProveShard({
        catalogDir: tmp,
        repoRoot: ROOT,
        shard: 1,
        shards: 1,
        rlimit: 5_000,
        retryRlimit: 6_000,
        maxRetries: 2,
        noCache: true,
        requireZ3: true,
      });
      assert.equal(stillUnknown.ok, false, "still-UNKNOWN after bounded retries must remain failed");
      assert.equal(stillUnknown.proved, 0);
      assert.equal(stillUnknown.results[0]?.verdict, "UNKNOWN");
      assert.equal(stillUnknown.results[0]?.retriedWithRlimit, 6_000);
      assert.deepEqual(stillUnknown.results[0]?.seedsTried, [0, 1, 2]);

      // 4. Per-VC wall timeout enforcement: genuine solver VC timeout on a heavy obligation
      //    returns a receipt classified as TIMEOUT (never PROVED/UNKNOWN) and retries with a fresh seed.
      const slowTmp = mkdtempSync(join(tmpdir(), "zl-cat-prove-timeout-"));
      try {
        const slowDst = join(slowTmp, "log", "token_bucket_step@0.0.0");
        mkdirSync(join(slowTmp, "log"), { recursive: true });
        copyCatalogBundle(join(ROOT, "catalog/log/token_bucket_step@0.0.0/x86_64"), slowDst);
        const timedOut = runCatalogProveShard({
          catalogDir: slowTmp,
          repoRoot: ROOT,
          shard: 1,
          shards: 1,
          rlimit: 100_000_000,
          timeoutMs: 1_000,
          maxRetries: 1,
          noCache: true,
          requireZ3: true,
        });
        assert.equal(timedOut.ok, false, "timed-out obligation must never count as PROVED");
        assert.equal(timedOut.proved, 0);
        assert.equal(timedOut.results[0]?.verdict, "TIMEOUT");
        assert.deepEqual(timedOut.results[0]?.seedsTried, [0, 1]);
      } finally {
        rmSync(slowTmp, { recursive: true, force: true });
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  },
);
