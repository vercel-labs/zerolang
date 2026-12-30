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
  discoverCatalogProofObligations,
  evaluateShardOutcomes,
  parseKnownFailingLedger,
  reconcileCatalogInventory,
  reconcileObligationShards,
  shardObligations,
  type CatalogProveShardReport,
} from "../scripts/catalog-prove-shard.ts";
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

test("known-failing ledger validates checked-in file and enforces shrink-only fail-closed rules", () => {
  const all = discoverCatalogProofObligations();
  const allIds = new Set(all.map((o) => o.obligationId));
  const rawCheckedIn = readFileSync(join(ROOT, "scripts/catalog-prove-known-failing.json"), "utf8");
  const checkedIn = parseKnownFailingLedger(rawCheckedIn, allIds);
  assert.equal(checkedIn.ok, true, checkedIn.ok ? "" : checkedIn.message);

  // Negative: stale ID, duplicate ID, unsorted IDs.
  const stale = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [{ id: "no/such@0.0.0:linux-x86_64", reason: "test" }] }),
    allIds,
  );
  assert.equal(stale.ok, false);

  const idA = all[0]!.obligationId;
  const idB = all[1]!.obligationId;
  const unsorted = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [{ id: idB, reason: "b" }, { id: idA, reason: "a" }] }),
    allIds,
  );
  assert.equal(unsorted.ok, false);

  const dup = parseKnownFailingLedger(
    JSON.stringify({ schema: CATALOG_PROVE_KNOWN_FAILING_SCHEMA, entries: [{ id: idA, reason: "a" }, { id: idA, reason: "a2" }] }),
    allIds,
  );
  assert.equal(dup.ok, false);

  // Outcome evaluation: known failure passes; unexpected failure fails; unexpectedly proved fails (shrink-only).
  const kfSet = new Set([idA]);
  const knownOnly = evaluateShardOutcomes(
    [
      { obligationId: idA, target: "linux-x86_64", ok: false, verdict: "TIMEOUT", elapsedMs: 1, message: "timeout" },
      { obligationId: idB, target: "linux-x86_64", ok: true, verdict: "PROVED", elapsedMs: 1, message: null },
    ],
    kfSet,
  );
  assert.equal(knownOnly.ok, true);
  assert.equal(knownOnly.knownFailed, 1);
  assert.equal(knownOnly.unexpectedFailed, 0);

  const unexpectedFail = evaluateShardOutcomes(
    [{ obligationId: idB, target: "linux-x86_64", ok: false, verdict: "REFUTED", elapsedMs: 1, message: "bad" }],
    kfSet,
  );
  assert.equal(unexpectedFail.ok, false);
  assert.equal(unexpectedFail.unexpectedFailed, 1);

  const shrinkRequired = evaluateShardOutcomes(
    [{ obligationId: idA, target: "linux-x86_64", ok: true, verdict: "PROVED", elapsedMs: 1, message: null }],
    kfSet,
  );
  assert.equal(shrinkRequired.ok, false);
  assert.deepEqual(shrinkRequired.unexpectedlyProved, [idA]);
});
