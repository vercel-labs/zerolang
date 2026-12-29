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

const P2_W1_BUNDLES = [
  { id: "crypto/chacha20_qr", dir: "catalog/crypto/chacha20_qr@0.0.0/x86_64", hex: "src/x86_64/chacha20_qr.hex", bytes: 68 },
  { id: "crypto/ct_is_zero", dir: "catalog/crypto/ct_is_zero@0.0.0/x86_64", hex: "src/x86_64/ct_is_zero.hex", bytes: 44 },
  { id: "crypto/ct_memeq", dir: "catalog/crypto/ct_memeq@0.0.0/x86_64", hex: "src/x86_64/ct_memeq.hex", bytes: 55 },
  { id: "crypto/ct_memzero", dir: "catalog/crypto/ct_memzero@0.0.0/x86_64", hex: "src/x86_64/ct_memzero.hex", bytes: 25 },
  { id: "crypto/ct_select_u64", dir: "catalog/crypto/ct_select_u64@0.0.0/x86_64", hex: "src/x86_64/ct_select_u64.hex", bytes: 28 },
] as const;

test("Phase 2 W1: all 5 catalog/crypto bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of P2_W1_BUNDLES) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w1-tamper-"));
  try {
    const copyDir = join(tmp, "ct_memeq@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/crypto/ct_memeq@0.0.0/x86_64"), copyDir);
    const hexPath = join(copyDir, "x86_64/code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 2 W1: all 5 catalog/crypto bundles execute their v2 public cases natively", () => {
  for (const b of P2_W1_BUNDLES) {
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
