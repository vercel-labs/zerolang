import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle, readCatalogContract } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const W3_BUNDLES = [
  { id: "buf/bitset_popcount", dir: "catalog/buf/bitset_popcount@0.0.0/x86_64", hex: "src/x86_64/bitset_popcount.hex", bytes: 65 },
  { id: "buf/bitset_first_set", dir: "catalog/buf/bitset_first_set@0.0.0/x86_64", hex: "src/x86_64/bitset_first_set.hex", bytes: 68 },
  { id: "buf/u64_max", dir: "catalog/buf/u64_max@0.0.0/x86_64", hex: "src/x86_64/u64_max.hex", bytes: 27 },
  { id: "sort/is_sorted_u8", dir: "catalog/sort/is_sorted_u8@0.0.0/x86_64", hex: "src/x86_64/is_sorted_u8.hex", bytes: 43 },
  { id: "sort/bsearch_u8", dir: "catalog/sort/bsearch_u8@0.0.0/x86_64", hex: "src/x86_64/bsearch_u8.hex", bytes: 74 },
] as const;

test("Phase 1 W3: all 5 buf/ and sort/ bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of W3_BUNDLES) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    assert.equal((JSON.parse(ver.stdout) as { ok: boolean }).ok, true);

    const hexRel = join(b.dir, "code.hex");
    const fmt = runCli(["fmt", "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", "linux-x86_64", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const parsed = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.equal(parsed.bytes.length, b.bytes);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-w3-tamper-"));
  try {
    const copyDir = join(tmp, "bsearch_u8@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/sort/bsearch_u8@0.0.0/x86_64"), copyDir);
    const hexPath = join(copyDir, "x86_64/code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 1 W3: all 5 buf/ and sort/ bundles execute their v2 public cases natively", () => {
  for (const b of W3_BUNDLES) {
    const absDir = join(ROOT, b.dir);
    const cRaw = parseJson(JSON.stringify(readCatalogContract(absDir)));
    const tRaw = parseJson(readFileSync(resolveBundleFileOnDisk(absDir, "tests/public.json")!.path, "utf8"));
    const hRaw = parseHexInput(readFileSync(join(absDir, "code.hex"), "utf8"));
    assert.equal(cRaw.ok && tRaw.ok && hRaw.ok, true);
    if (!cRaw.ok || !tRaw.ok || !hRaw.ok) continue;
    const contract = validateContract(cRaw.value);
    assert.equal(contract.ok, true);
    if (!contract.ok) continue;

    const report = runPublicCases(b.id, hRaw.bytes, tRaw.value, "linux-x86_64", contract.value);
    if (report.host !== "") continue;
    assert.equal(report.failed, 0, `${b.id}: ${JSON.stringify(report.cases)}`);
    assert.equal(report.skipped, 0, `${b.id}: skipped cases`);
    assert.ok(report.executed >= 6, `${b.id}: expected >=6 executed cases`);
  }
});
