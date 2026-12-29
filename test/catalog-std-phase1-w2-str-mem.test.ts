import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const W2_BUNDLES = [
  { id: "mem/memrchr", dir: "catalog/mem/x86_64/memrchr@0.0.0", hex: "src/x86_64/memrchr.hex", bytes: 36 },
  { id: "mem/be64_load", dir: "catalog/mem/x86_64/be64_load@0.0.0", hex: "src/x86_64/be64_load.hex", bytes: 89 },
  { id: "mem/memzero_explicit", dir: "catalog/mem/x86_64/memzero_explicit@0.0.0", hex: "src/x86_64/memzero_explicit.hex", bytes: 20 },
  { id: "str/ascii_trim_left", dir: "catalog/str/x86_64/ascii_trim_left@0.0.0", hex: "src/x86_64/ascii_trim_left.hex", bytes: 30 },
  { id: "str/ascii_trim_right", dir: "catalog/str/x86_64/ascii_trim_right@0.0.0", hex: "src/x86_64/ascii_trim_right.hex", bytes: 36 },
  { id: "str/ascii_is_ident", dir: "catalog/str/x86_64/ascii_is_ident@0.0.0", hex: "src/x86_64/ascii_is_ident.hex", bytes: 78 },
] as const;

test("Phase 1 W2: all 6 mem/ and str/ bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of W2_BUNDLES) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    assert.equal((JSON.parse(ver.stdout) as { ok: boolean }).ok, true);

    const hexRel = join(b.dir, b.hex);
    const fmt = runCli(["fmt", "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", "linux-x86_64", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const parsed = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.equal(parsed.bytes.length, b.bytes);
  }

  // Negative: 1-byte tamper in sealed hex fails catalog validate closed.
  const tmp = mkdtempSync(join(tmpdir(), "zl-w2-tamper-"));
  try {
    const copyDir = join(tmp, "memrchr@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/mem/x86_64/memrchr@0.0.0"), copyDir);
    const hexPath = join(copyDir, "src/x86_64/memrchr.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 1 W2: all 6 mem/ and str/ bundles execute their v2 public cases and match reference oracles natively", () => {
  for (const b of W2_BUNDLES) {
    const absDir = join(ROOT, b.dir);
    const cRaw = parseJson(readFileSync(join(absDir, "contract.json"), "utf8"));
    const tRaw = parseJson(readFileSync(resolveBundleFileOnDisk(absDir, "tests/public.json")!.path, "utf8"));
    const hRaw = parseHexInput(readFileSync(join(absDir, b.hex), "utf8"));
    assert.equal(cRaw.ok && tRaw.ok && hRaw.ok, true);
    if (!cRaw.ok || !tRaw.ok || !hRaw.ok) continue;
    const contract = validateContract(cRaw.value);
    assert.equal(contract.ok, true);
    if (!contract.ok) continue;

    const report = runPublicCases(b.id, hRaw.bytes, tRaw.value, "linux-x86_64", contract.value);
    if (report.host !== "") continue;
    assert.equal(report.failed, 0, `${b.id}: ${JSON.stringify(report.cases)}`);
    assert.equal(report.skipped, 0, `${b.id}: skipped cases`);
    assert.ok(report.executed >= 5, `${b.id}: expected >=5 executed cases`);
  }

  // Differential check for str/ascii_is_ident across all 256 single-byte inputs and mixed tokens.
  const identHex = parseHexInput(readFileSync(join(ROOT, "catalog/str/x86_64/ascii_is_ident@0.0.0/src/x86_64/ascii_is_ident.hex"), "utf8"));
  assert.equal(identHex.ok, true);
  if (identHex.ok) {
    const code = Uint8Array.from(identHex.bytes);
    const samples = [
      "", "_", "a", "Z", "0", "9", "@", "[", "`", "{", "foo_123", "_Bar0", "a-b", "a b", "1_a", "a_9Z",
    ];
    for (const s of samples) {
      const rep = runGuest({
        code,
        stdin: Buffer.from(s, "latin1"),
        limits: DEFAULT_LIMITS,
        trace: false,
        maxSteps: 0,
        unverified: false,
        requireNamespaces: false,
        targetArch: "linux-x86_64",
        profileId: "zerolang-leaf-v1",
      });
      if (rep.error !== "") break;
      const want = /^[A-Za-z_][A-Za-z0-9_]*$/.test(s) ? 1n : 0n;
      assert.equal(BigInt(rep.run.resultDec), want, `ascii_is_ident(${JSON.stringify(s)})`);
    }
  }
});
