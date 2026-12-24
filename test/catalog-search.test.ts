import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { searchCatalog, showCatalogRoutine } from "../src/catalog/search.ts";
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
