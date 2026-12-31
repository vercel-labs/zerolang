import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { readSealedIntentSummary, sha256Buffer } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle, readCatalogContract } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P2_W3_JSON_BUNDLES = [
  { id: "json/skip_ws", dir: "catalog/json/skip_ws@0.0.0/x86_64", hex: "src/x86_64/skip_ws.hex", bytes: 37, minCases: 12 },
  { id: "json/classify_token", dir: "catalog/json/classify_token@0.0.0/x86_64", hex: "src/x86_64/classify_token.hex", bytes: 103, minCases: 15 },
  { id: "json/is_literal", dir: "catalog/json/is_literal@0.0.0/x86_64", hex: "src/x86_64/is_literal.hex", bytes: 118, minCases: 15 },
  { id: "json/string_end", dir: "catalog/json/string_end@0.0.0/x86_64", hex: "src/x86_64/string_end.hex", bytes: 250, minCases: 15 },
  { id: "json/number_end", dir: "catalog/json/number_end@0.0.0/x86_64", hex: "src/x86_64/number_end.hex", bytes: 369, minCases: 15 },
] as const;

test("Phase 2 W3: all 5 catalog/json bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of P2_W3_JSON_BUNDLES) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w3-json-tamper-"));
  try {
    const copyDir = join(tmp, "string_end@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/json/string_end@0.0.0/x86_64"), copyDir);
    const hexPath = join(copyDir, "x86_64/code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 2 W3: all 5 catalog/json bundles execute their v2 public cases natively", () => {
  for (const b of P2_W3_JSON_BUNDLES) {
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
    assert.ok(report.executed >= b.minCases, `${b.id}: expected >=${String(b.minCases)} executed cases`);
  }
});

test("Phase 2 W3: all 5 catalog/json bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P2_W3_JSON_BUNDLES) {
    const specPath = existsSync(join(b.dir, "spec.json"))
      ? join(b.dir, "spec.json")
      : join(b.dir, "..", "spec.json");
    const hintsPath = existsSync(join(b.dir, "proof.json"))
      ? join(b.dir, "proof.json")
      : join(b.dir, "proof/x86_64/proof.json");
    const pr = runCli([
      "prove",
      "--hex",
      join(b.dir, "code.hex"),
      "--contract",
      b.dir,
      "--spec",
      specPath,
      "--hints",
      hintsPath,
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
    const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
    assert.equal(rep.ok, true, `${b.id} not ok`);
    assert.equal(rep.verdict, "PROVED", `${b.id} verdict=${rep.verdict}`);
  }
});

test("Phase 2 W3: catalog place supports --id and returns offset + compact ABI card, and catalog search resolves json Rosetta aliases", () => {
  // Rosetta alias lookup for json
  const sRes = runCli(["catalog", "search", "--q", "json_string", "--target", "linux-x86_64", "--compact"]);
  assert.equal(sRes.status, 0, sRes.stdout + sRes.stderr);
  const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
  assert.equal(sRep.ok, true);
  assert.equal(sRep.matches[0]?.id, "json/string_end@0.0.0");

  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w3-place-id-"));
  try {
    const proj = join(tmp, "proj");
    const cr = runCli([
      "create",
      proj,
      "--range",
      "entry:4096:128",
      "--range",
      "skip_ws:4224:128",
      "--leaf",
      "31 c0 c3",
      "--compact",
    ]);
    assert.equal(cr.status, 0, cr.stdout + cr.stderr);

    // Positive: catalog place --id resolves json/skip_ws and prints offset + ABI card
    const pl = runCli([
      "catalog",
      "place",
      "--project",
      proj,
      "--id",
      "json/skip_ws",
      "--range",
      "skip_ws",
      "--compact",
    ]);
    assert.equal(pl.status, 0, pl.stdout + pl.stderr);
    const plRep = JSON.parse(pl.stdout) as {
      ok: boolean;
      range: string;
      offset: number;
      bundle: string;
      used_length: number;
      capacity: number;
      summary: string;
      params: string[];
      returns: string[];
      clobbers: string[];
    };
    assert.equal(plRep.ok, true);
    assert.equal(plRep.range, "skip_ws");
    assert.equal(plRep.offset, 4224);
    assert.equal(plRep.bundle, "json/skip_ws@0.0.0");
    assert.equal(plRep.used_length, 37);
    assert.equal(plRep.capacity, 128);
    assert.ok(plRep.summary.includes("whitespace"));
    assert.deepEqual(plRep.params, ["rdi:buf(ptr)", "rsi:len(int)"]);
    assert.deepEqual(plRep.returns, ["rax:offset(int)"]);
    assert.deepEqual(plRep.clobbers, ["rax", "rcx", "flags"]);

    // Negative: passing both --bundle and --id exits 2 (usage error)
    const both = runCli([
      "catalog",
      "place",
      "--project",
      proj,
      "--bundle",
      "catalog/json/skip_ws@0.0.0/x86_64",
      "--id",
      "json/skip_ws",
      "--range",
      "skip_ws",
    ]);
    assert.equal(both.status, 2);

    // Negative: nonexistent --id fails closed with not-found
    const missing = runCli([
      "catalog",
      "place",
      "--project",
      proj,
      "--id",
      "json/does_not_exist",
      "--range",
      "skip_ws",
    ]);
    assert.equal(missing.status, 1);
    assert.equal((JSON.parse(missing.stdout) as { code: string }).code, "not-found");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog place refuses symlinked intent.md and sealed summary reader rejects symlink or digest mismatch without leaking external content", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w3-intent-symlink-"));
  const sentinel = "EXTERNAL_SECRET_DO_NOT_LEAK_9f2a4c";
  try {
    const outsideFile = join(tmp, "outside.txt");
    writeFileSync(outsideFile, sentinel + "\n", "utf8");

    const bundleCopy = join(tmp, "skip_ws@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/json/skip_ws@0.0.0/x86_64"), bundleCopy);
    const sealedIntentBytes = readFileSync(resolveBundleFileOnDisk(bundleCopy, "intent.md")!.path);
    const expectedSha = sha256Buffer(sealedIntentBytes);
    const rootReal = realpathSync(bundleCopy);

    // Replace intent.md with a symlink pointing outside the bundle directory
    unlinkSync(join(bundleCopy, "intent.md"));
    symlinkSync(outsideFile, join(bundleCopy, "intent.md"));

    // 1. Direct sealed summary reader must fail closed on symlink and never leak sentinel
    const directSym = readSealedIntentSummary(bundleCopy, rootReal, expectedSha);
    assert.equal(directSym.ok, false);
    if (directSym.ok === false) {
      assert.equal(directSym.message.includes(sentinel), false);
    }

    // 2. CLI catalog place must fail closed on symlinked intent.md and print nothing from outsideFile
    const proj = join(tmp, "proj");
    const cr = runCli([
      "create",
      proj,
      "--range",
      "entry:4096:128",
      "--range",
      "skip_ws:4224:128",
      "--leaf",
      "31 c0 c3",
      "--compact",
    ]);
    assert.equal(cr.status, 0, cr.stdout + cr.stderr);

    const pl = runCli([
      "catalog",
      "place",
      "--project",
      proj,
      "--bundle",
      bundleCopy,
      "--range",
      "skip_ws",
      "--compact",
    ]);
    assert.equal(pl.status, 1);
    assert.equal(pl.stdout.includes(sentinel), false);
    assert.equal(pl.stderr.includes(sentinel), false);

    // 3. Regular file swapped with modified bytes fails digest verification without leaking new content
    unlinkSync(join(bundleCopy, "intent.md"));
    writeFileSync(join(bundleCopy, "intent.md"), sentinel + "\n", "utf8");
    const directTamper = readSealedIntentSummary(bundleCopy, rootReal, expectedSha);
    assert.equal(directTamper.ok, false);
    if (directTamper.ok === false) {
      assert.equal(directTamper.code, "catalog-digest-mismatch");
      assert.equal(directTamper.message.includes(sentinel), false);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
