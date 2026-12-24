import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { searchCatalog, showCatalogRoutine } from "../src/catalog/search.ts";
import { computeBundleDigest } from "../src/catalog/validate.ts";
import { ROOT, runCli } from "./harness.ts";

type DiscoveryQuery = {
  id: string;
  query: string;
  target: string;
  profile: string;
  kind: string;
  expected_families: string[];
  forbidden_families?: string[];
  abstain: boolean;
};

test("frozen 15-query discovery suite: 100% hit@1 on positive queries, 100% abstention on negative controls, 0 invalid hits", () => {
  const raw = JSON.parse(readFileSync(join(ROOT, "bench/catalog-stdlib/queries.json"), "utf8")) as {
    queries: DiscoveryQuery[];
  };
  assert.equal(raw.queries.length, 15);

  for (const q of raw.queries) {
    const res = searchCatalog({
      target: q.target,
      profile: q.profile,
      query: q.query,
      limit: 5,
    });
    assert.equal(res.ok, true, q.id);
    assert.ok(res.total_scanned >= 108, `${q.id}: expected full catalog scan`);
    const ids = res.matches.map((m) => m.id);
    if (q.abstain) {
      assert.deepEqual(ids, [], `${q.id} (${q.kind}) should abstain, got ${JSON.stringify(ids)}`);
    } else {
      assert.ok(ids.length >= 1, `${q.id}: expected at least one match`);
      assert.ok(
        q.expected_families.includes(ids[0] as string),
        `${q.id}: expected hit@1 in ${JSON.stringify(q.expected_families)}, got ${JSON.stringify(ids)}`,
      );
      for (const ff of q.forbidden_families ?? []) {
        assert.equal(ids.includes(ff), false, `${q.id}: forbidden incompatible routine ${ff} returned`);
      }
    }
    // Discovery payload must stay compact (orders of magnitude smaller than a flat full-catalog dump).
    assert.ok(JSON.stringify(res).length < 2400, `${q.id}: search response too large`);
  }
});

test("CLI zero catalog search and show work end to end, enforce flags, and return verbatim sealed hex", () => {
  const searchRes = runCli([
    "catalog",
    "search",
    "--target",
    "linux-x86_64",
    "--profile",
    "zerolang-func-v2",
    "--q",
    "std::str::from_utf8",
    "--limit",
    "3",
    "--json",
  ]);
  assert.equal(searchRes.status, 0, searchRes.stderr);
  const searchJson = JSON.parse(searchRes.stdout) as {
    ok: boolean;
    matches: { id: string; version: string; source_hex: string }[];
  };
  assert.equal(searchJson.ok, true);
  assert.equal(searchJson.matches[0]?.id, "utf8/validate");

  const showRes = runCli([
    "catalog",
    "show",
    "--id",
    "utf8/validate@0.0.0",
    "--target",
    "linux-x86_64",
    "--hex",
    "--json",
  ]);
  assert.equal(showRes.status, 0, showRes.stderr);
  const showJson = JSON.parse(showRes.stdout) as {
    ok: boolean;
    id: string;
    code_bytes: number;
    source_hex: string;
    hex: string;
  };
  assert.equal(showJson.ok, true);
  assert.equal(showJson.id, "utf8/validate");
  assert.equal(showJson.code_bytes, 201);
  assert.equal(
    showJson.hex,
    readFileSync(join(ROOT, "catalog", showJson.source_hex), "utf8"),
    "catalog show --hex must match sealed source byte-for-byte",
  );
});

test("CLI zero catalog search and show fail closed on negative inputs (bad limit, unknown flag, missing routine)", () => {
  const badLimit = runCli(["catalog", "search", "--limit", "0", "--json"]);
  assert.equal(badLimit.status, 2);

  const badFlag = runCli(["catalog", "search", "--bogus", "1"]);
  assert.equal(badFlag.status, 2);

  const missingId = runCli(["catalog", "show", "--json"]);
  assert.equal(missingId.status, 2);

  const notFound = runCli(["catalog", "show", "--id", "utf8/does_not_exist", "--json"]);
  assert.equal(notFound.status, 1);
  const parsed = JSON.parse(notFound.stdout) as { ok: boolean; code: string };
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, "not-found");

  const wrongTarget = showCatalogRoutine("utf8/validate", { target: "linux-aarch64" });
  assert.equal(wrongTarget.ok, false);
  if (!wrongTarget.ok) {
    assert.equal(wrongTarget.code, "not-found");
  }
});

function sha256Of(buf: Buffer | string): string {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

test("catalog search and show fail closed on tampered source/contract and support v2 bundles sealing contracts/<name>.json", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-search-seal-"));
  try {
    const srcBundle = join(ROOT, "catalog/utf8/validate@0.0.0");
    const destDomain = join(tmp, "utf8");
    mkdirSync(destDomain, { recursive: true });

    // 1. Tampered source hex without updating seals: excluded from search and refused by show.
    const tamperedDir = join(destDomain, "validate@0.0.0");
    cpSync(srcBundle, tamperedDir, { recursive: true });
    const hexPath = join(tamperedDir, "src/x86_64/validate.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");

    const searchTampered = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-func-v2",
      query: "utf8 validate",
    });
    assert.deepEqual(searchTampered.matches, [], "tampered source bundle must be omitted from search");

    const showTampered = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      includeHex: true,
    });
    assert.equal(showTampered.ok, false, "tampered source bundle must be refused by show");
    if (!showTampered.ok) {
      assert.equal(showTampered.code, "catalog-digest-mismatch");
    }

    // 2. Tampered contract.json without updating seals: also excluded and refused.
    rmSync(tamperedDir, { recursive: true, force: true });
    cpSync(srcBundle, tamperedDir, { recursive: true });
    const cPath = join(tamperedDir, "contract.json");
    writeFileSync(cPath, readFileSync(cPath, "utf8") + "\n", "utf8");
    const searchTamperedContract = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-func-v2",
      query: "utf8 validate",
    });
    assert.deepEqual(searchTamperedContract.matches, [], "tampered contract bundle must be omitted from search");
    const showTamperedContract = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
    });
    assert.equal(showTamperedContract.ok, false);
    if (!showTamperedContract.ok) {
      assert.equal(showTamperedContract.code, "catalog-digest-mismatch");
    }

    // 3. Valid v2 bundle sealing its contract under `contracts/validate.json` (no top-level contract.json).
    rmSync(tamperedDir, { recursive: true, force: true });
    cpSync(srcBundle, tamperedDir, { recursive: true });
    mkdirSync(join(tamperedDir, "contracts"), { recursive: true });
    const contractText = readFileSync(join(tamperedDir, "contract.json"), "utf8");
    unlinkSync(join(tamperedDir, "contract.json"));
    writeFileSync(join(tamperedDir, "contracts/validate.json"), contractText, "utf8");
    const mRaw = JSON.parse(readFileSync(join(tamperedDir, "manifest.json"), "utf8")) as {
      schema: string;
      kind: string;
      id: string;
      version: string;
      files: Record<string, string>;
      bundle_digest: string;
      tests_digest?: string;
    };
    delete mRaw.files["contract.json"];
    mRaw.files["contracts/validate.json"] = sha256Of(contractText);
    const sortedFiles: Record<string, string> = {};
    for (const k of Object.keys(mRaw.files).sort()) {
      sortedFiles[k] = mRaw.files[k] as string;
    }
    mRaw.files = sortedFiles;
    const entries = Object.keys(sortedFiles).map((path) => ({ path, sha256: sortedFiles[path] as string }));
    mRaw.bundle_digest = computeBundleDigest(entries, "routine");
    writeFileSync(join(tamperedDir, "manifest.json"), JSON.stringify(mRaw, null, 2) + "\n", "utf8");

    const searchNested = searchCatalog({
      catalogDir: tmp,
      target: "linux-x86_64",
      profile: "zerolang-func-v2",
      query: "utf8 validate",
    });
    assert.equal(searchNested.matches.length, 1, "v2 bundle with contracts/<name>.json must be found by search");
    assert.equal(searchNested.matches[0]?.id, "utf8/validate");

    const showNested = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      includeHex: true,
    });
    assert.equal(showNested.ok, true, showNested.ok ? "" : showNested.message);
    if (showNested.ok) {
      assert.equal(showNested.id, "utf8/validate");
      assert.equal(showNested.code_bytes, 201);
      assert.equal(showNested.hex, readFileSync(join(srcBundle, "src/x86_64/validate.hex"), "utf8"));
    }

    // 4. `catalog show --out <path>` validates + verifies and writes verbatim hex; refuses symlink targets.
    const outFile = join(tmp, "copied.hex");
    const showOut = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      outPath: outFile,
    });
    assert.equal(showOut.ok, true, showOut.ok ? "" : showOut.message);
    if (showOut.ok) {
      assert.equal(showOut.wrote, outFile);
      assert.equal(readFileSync(outFile, "utf8"), readFileSync(join(srcBundle, "src/x86_64/validate.hex"), "utf8"));
    }
    const symOut = join(tmp, "link.hex");
    symlinkSync(outFile, symOut);
    const badSym = showCatalogRoutine("utf8/validate@0.0.0", {
      catalogDir: tmp,
      target: "linux-x86_64",
      outPath: symOut,
    });
    assert.equal(badSym.ok, false);
    if (!badSym.ok) assert.equal(badSym.code, "usage");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
