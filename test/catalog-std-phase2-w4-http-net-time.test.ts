import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P2_W4_BUNDLES = [
  { id: "time/is_leap_year", dir: "catalog/time/x86_64/is_leap_year@0.0.0", hex: "src/x86_64/is_leap_year.hex", bytes: 47, minCases: 14 },
  { id: "time/rfc3339_date_valid", dir: "catalog/time/x86_64/rfc3339_date_valid@0.0.0", hex: "src/x86_64/rfc3339_date_valid.hex", bytes: 295, minCases: 15 },
  { id: "http/eoh_scan", dir: "catalog/http/x86_64/eoh_scan@0.0.0", hex: "src/x86_64/eoh_scan.hex", bytes: 137, minCases: 12 },
  { id: "http/req_line_method", dir: "catalog/http/x86_64/req_line_method@0.0.0", hex: "src/x86_64/req_line_method.hex", bytes: 167, minCases: 12 },
  { id: "http/chunk_size_parse", dir: "catalog/http/x86_64/chunk_size_parse@0.0.0", hex: "src/x86_64/chunk_size_parse.hex", bytes: 173, minCases: 14 },
  { id: "net/ipv4_parse", dir: "catalog/net/x86_64/ipv4_parse@0.0.0", hex: "src/x86_64/ipv4_parse.hex", bytes: 183, minCases: 15 },
] as const;

test("Phase 2 W4: all 6 time/http/net bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of P2_W4_BUNDLES) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-p2-w4-tamper-"));
  try {
    const copyDir = join(tmp, "ipv4_parse@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/net/x86_64/ipv4_parse@0.0.0"), copyDir);
    const hexPath = join(copyDir, "src/x86_64/ipv4_parse.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 2 W4: all 6 time/http/net bundles execute their v2 public cases natively", () => {
  for (const b of P2_W4_BUNDLES) {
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
    assert.ok(report.executed >= b.minCases, `${b.id}: expected >=${String(b.minCases)} executed cases`);
  }
});

test("Phase 2 W4: all 6 time/http/net bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P2_W4_BUNDLES) {
    const pr = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      join(b.dir, b.hex),
      "--contract",
      join(b.dir, "contract.json"),
      "--spec",
      join(b.dir, "spec.json"),
      "--hints",
      join(b.dir, "proof/x86_64/proof.json"),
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

test("Phase 2 W4: catalog search resolves Rosetta aliases for http, net, and time routines", () => {
  for (const [q, expected] of [
    ["inet_aton", "net/ipv4_parse@0.0.0"],
    ["rfc3339", "time/rfc3339_date_valid@0.0.0"],
    ["leap_year", "time/is_leap_year@0.0.0"],
    ["chunk_size", "http/chunk_size_parse@0.0.0"],
    ["http_eoh", "http/eoh_scan@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-x86_64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }
});
