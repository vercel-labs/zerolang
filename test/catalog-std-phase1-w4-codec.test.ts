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

const W4_BUNDLES = [
  { id: "codec/hex_is_valid", dir: "catalog/codec/hex_is_valid@0.0.0/x86_64", hex: "src/x86_64/hex_is_valid.hex", bytes: 52 },
  { id: "codec/url_percent_valid", dir: "catalog/codec/url_percent_valid@0.0.0/x86_64", hex: "src/x86_64/url_percent_valid.hex", bytes: 93 },
  { id: "codec/b64_is_valid", dir: "catalog/codec/b64_is_valid@0.0.0/x86_64", hex: "src/x86_64/b64_is_valid.hex", bytes: 97 },
  { id: "codec/csv_next_field_len", dir: "catalog/codec/csv_next_field_len@0.0.0/x86_64", hex: "src/x86_64/csv_next_field_len.hex", bytes: 171 },
] as const;

test("Phase 1 W4: all 4 catalog/codec bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of W4_BUNDLES) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-w4-tamper-"));
  try {
    const copyDir = join(tmp, "b64_is_valid@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/codec/b64_is_valid@0.0.0/x86_64"), copyDir);
    const hexPath = join(copyDir, "x86_64/code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 1 W4: all 4 catalog/codec bundles execute their v2 public cases natively", () => {
  for (const b of W4_BUNDLES) {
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
    assert.ok(report.executed >= 10, `${b.id}: expected >=10 executed cases`);
  }
});
