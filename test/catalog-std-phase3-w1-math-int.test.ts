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

const P3_W1_MATH_BUNDLES = [
  { id: "math/sat_add_u64", dir: "catalog/math/x86_64/sat_add_u64@0.0.0", hex: "src/x86_64/sat_add_u64.hex", bytes: 16, minCases: 10, proved: true },
  { id: "math/sat_sub_u64", dir: "catalog/math/x86_64/sat_sub_u64@0.0.0", hex: "src/x86_64/sat_sub_u64.hex", bytes: 11, minCases: 10, proved: true },
  { id: "math/rotl_u64", dir: "catalog/math/x86_64/rotl_u64@0.0.0", hex: "src/x86_64/rotl_u64.hex", bytes: 25, minCases: 10, proved: true },
  { id: "math/rotr_u64", dir: "catalog/math/x86_64/rotr_u64@0.0.0", hex: "src/x86_64/rotr_u64.hex", bytes: 25, minCases: 10, proved: true },
  { id: "math/clz_u64", dir: "catalog/math/x86_64/clz_u64@0.0.0", hex: "src/x86_64/clz_u64.hex", bytes: 119, minCases: 12, proved: true },
  { id: "math/ctz_u64", dir: "catalog/math/x86_64/ctz_u64@0.0.0", hex: "src/x86_64/ctz_u64.hex", bytes: 98, minCases: 12, proved: true },
  { id: "math/isqrt_u32", dir: "catalog/math/x86_64/isqrt_u32@0.0.0", hex: "src/x86_64/isqrt_u32.hex", bytes: 47, minCases: 12, proved: false },
] as const;

test("Phase 3 W1: all 7 catalog/math integer bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of P3_W1_MATH_BUNDLES) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-p3-w1-math-tamper-"));
  try {
    const copyDir = join(tmp, "clz_u64@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/math/x86_64/clz_u64@0.0.0"), copyDir);
    const hexPath = join(copyDir, "src/x86_64/clz_u64.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 3 W1: all 7 catalog/math integer bundles execute v2 public cases natively and isqrt_u32 passes differential oracle", () => {
  for (const b of P3_W1_MATH_BUNDLES) {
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

  // Differential oracle check on math/isqrt_u32 across boundary + deterministic PRNG u32 inputs
  const absIsqrt = join(ROOT, "catalog/math/x86_64/isqrt_u32@0.0.0");
  const cRaw = parseJson(readFileSync(join(absIsqrt, "contract.json"), "utf8"));
  const hRaw = parseHexInput(readFileSync(join(absIsqrt, "src/x86_64/isqrt_u32.hex"), "utf8"));
  assert.equal(cRaw.ok && hRaw.ok, true);
  if (cRaw.ok && hRaw.ok) {
    const contract = validateContract(cRaw.value);
    assert.equal(contract.ok, true);
    if (contract.ok) {
      const inputs: number[] = [0, 1, 2, 3, 4, 8, 9, 10, 65535, 65536, 0x3fffffff, 0x40000000, 0x7fffffff, 0x80000000, 4294836224, 4294836225, 4294967295];
      let seed = 0x12345678;
      for (let i = 0; i < 40; i += 1) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        inputs.push(seed);
      }
      const suite = {
        schema: "zerolang-catalog-cases-v2",
        cases: inputs.map((n, idx) => ({
          name: `oracle_${String(idx)}`,
          buffers: {},
          params: { n },
          returns: { root: Math.floor(Math.sqrt(n)) },
        })),
      };
      const parsedSuite = parseJson(JSON.stringify(suite));
      assert.equal(parsedSuite.ok, true);
      if (parsedSuite.ok) {
        const rep = runPublicCases("math/isqrt_u32", hRaw.bytes, parsedSuite.value, "linux-x86_64", contract.value);
        if (rep.host === "") {
          assert.equal(rep.failed, 0, JSON.stringify(rep.cases));
          assert.equal(rep.executed, inputs.length);
        }
      }
    }
  }
});

test("Phase 3 W1: all 6 Tier P2 catalog/math integer bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P3_W1_MATH_BUNDLES) {
    if (!b.proved) continue;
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

test("Phase 3 W1: catalog search resolves Rosetta aliases for integer math and bit operations", () => {
  for (const [q, expected] of [
    ["saturating_add", "math/sat_add_u64@0.0.0"],
    ["saturating_sub", "math/sat_sub_u64@0.0.0"],
    ["rotate_left", "math/rotl_u64@0.0.0"],
    ["rotate_right", "math/rotr_u64@0.0.0"],
    ["leading_zeros", "math/clz_u64@0.0.0"],
    ["trailing_zeros", "math/ctz_u64@0.0.0"],
    ["isqrt", "math/isqrt_u32@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-x86_64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }
});
