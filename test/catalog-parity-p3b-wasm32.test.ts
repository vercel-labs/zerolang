import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P3B_WASM32 = [
  { id: "math-wasm/clz_u64", dir: "catalog/math/clz_u64@0.0.0/wasm32", hex: "src/wasm32/clz_u64.hex", target: "wasm32-core", func: "clz_u64", minCases: 12, proved: false },
  { id: "math-wasm/ctz_u64", dir: "catalog/math/ctz_u64@0.0.0/wasm32", hex: "src/wasm32/ctz_u64.hex", target: "wasm32-core", func: "ctz_u64", minCases: 12, proved: true },
  { id: "math-wasm/rotl_u64", dir: "catalog/math/rotl_u64@0.0.0/wasm32", hex: "src/wasm32/rotl_u64.hex", target: "wasm32-core", func: "rotl_u64", minCases: 10, proved: false },
  { id: "math-wasm/rotr_u64", dir: "catalog/math/rotr_u64@0.0.0/wasm32", hex: "src/wasm32/rotr_u64.hex", target: "wasm32-core", func: "rotr_u64", minCases: 10, proved: false },
  { id: "math-wasm/sat_add_u64", dir: "catalog/math/sat_add_u64@0.0.0/wasm32", hex: "src/wasm32/sat_add_u64.hex", target: "wasm32-core", func: "sat_add_u64", minCases: 10, proved: true },
  { id: "math-wasm/sat_sub_u64", dir: "catalog/math/sat_sub_u64@0.0.0/wasm32", hex: "src/wasm32/sat_sub_u64.hex", target: "wasm32-core", func: "sat_sub_u64", minCases: 10, proved: true },
  { id: "math-wasm/isqrt_u32", dir: "catalog/math/isqrt_u32@0.0.0/wasm32", hex: "src/wasm32/isqrt_u32.hex", target: "wasm32-core", func: "isqrt_u32", minCases: 13, proved: false },
  { id: "crypto-wasm/ct_select_u64", dir: "catalog/crypto/ct_select_u64@0.0.0/wasm32", hex: "src/wasm32/ct_select_u64.hex", target: "wasm32-core", func: "ct_select_u64", minCases: 10, proved: true },
  { id: "crypto-wasm/ct_is_zero", dir: "catalog/crypto/ct_is_zero@0.0.0/wasm32", hex: "src/wasm32/ct_is_zero.hex", target: "wasm32-core", func: "ct_is_zero", minCases: 10, proved: false },
  { id: "crypto-wasm/ct_memzero", dir: "catalog/crypto/ct_memzero@0.0.0/wasm32", hex: "src/wasm32/ct_memzero.hex", target: "wasm32-browser", func: "ct_memzero", minCases: 10, proved: false },
  { id: "crypto-wasm/chacha20_qr", dir: "catalog/crypto/chacha20_qr@0.0.0/wasm32", hex: "src/wasm32/chacha20_qr.hex", target: "wasm32-browser", func: "chacha20_qr", minCases: 12, proved: false },
  { id: "codec-wasm/b64_is_valid", dir: "catalog/codec/b64_is_valid@0.0.0/wasm32", hex: "src/wasm32/b64_is_valid.hex", target: "wasm32-core", func: "b64_is_valid", minCases: 11, proved: false },
  { id: "codec-wasm/csv_next_field_len", dir: "catalog/codec/csv_next_field_len@0.0.0/wasm32", hex: "src/wasm32/csv_next_field_len.hex", target: "wasm32-core", func: "csv_next_field_len", minCases: 13, proved: false },
  { id: "codec-wasm/url_percent_valid", dir: "catalog/codec/url_percent_valid@0.0.0/wasm32", hex: "src/wasm32/url_percent_valid.hex", target: "wasm32-core", func: "url_percent_valid", minCases: 10, proved: false },
] as const;

test("Parity Wave P3b: all 14 wasm32 crypto/codec/math bundles validate, verify, execute all 153 cases, and fail closed on tamper", () => {
  for (const b of P3B_WASM32) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    const vRep = JSON.parse(ver.stdout) as { ok: boolean; cases?: { executed: number; failed: number; skipped: number } };
    assert.equal(vRep.ok, true);
    assert.equal(vRep.cases?.failed, 0, `${b.id} failed cases`);
    assert.equal(vRep.cases?.skipped, 0, `${b.id} skipped cases`);
    assert.ok((vRep.cases?.executed ?? 0) >= b.minCases, `${b.id} executed=${String(vRep.cases?.executed)}`);

    const hexRel = join(b.dir, "code.hex");
    assert.equal(runCli(["fmt", "--target", b.target, "--file", hexRel, "--check"]).status, 0);
    const lint = runCli(["lint", "--target", b.target, "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const wVal = runCli(["validate-wasm", "--file", hexRel, "--json"]);
    assert.equal(wVal.status, 0);
    assert.equal((JSON.parse(wVal.stdout) as { ok: boolean }).ok, true);

    const intentText = readCatalogIntentForArch(join(ROOT, b.dir));
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|edi|esi|x0|x1|x2)\b/, `${b.id} intent.md has native reg`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p3b-tamper-"));
  try {
    const copy = join(tmp, "chacha20_qr_wasm");
    copyCatalogBundle(join(ROOT, "catalog/crypto/chacha20_qr@0.0.0/wasm32"), copy);
    writeFileSync(join(copy, "src/wasm32/chacha20_qr.hex"), readFileSync(join(copy, "src/wasm32/chacha20_qr.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P3b: all 4 Tier P2 wasm32 bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p3b-prove-"));
  try {
    for (const b of P3B_WASM32) {
      if (!b.proved) continue;
      const parsed = parseHexInput(readFileSync(join(ROOT, b.dir, "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      if (!parsed.ok) continue;
      const wasmPath = join(tmp, `${b.func}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const pr = runCli([
        "--experimental=prove",
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wasmPath,
        "--func",
        b.func,
        "--spec",
        join(b.dir, "spec.json"),
        "--hints",
        join(b.dir, "proof/wasm32/proof.json"),
        "--solver",
        "z3",
        "--no-cache",
      ]);
      assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
      const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
      assert.equal(rep.ok, true);
      assert.equal(rep.verdict, "PROVED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P3b: WebAssembly32 Rosetta search aliases and target-aware catalog show resolve crypto/codec/math bundles", () => {
  for (const [q, target, expected] of [
    ["chacha20", "wasm32-browser", "crypto-wasm/chacha20_qr@0.0.0"],
    ["base64", "wasm32-core", "codec-wasm/b64_is_valid@0.0.0"],
    ["csv", "wasm32-core", "codec-wasm/csv_next_field_len@0.0.0"],
    ["urlencode", "wasm32-core", "codec-wasm/url_percent_valid@0.0.0"],
    ["saturating_add", "wasm32-core", "math-wasm/sat_add_u64@0.0.0"],
    ["saturating_sub", "wasm32-core", "math-wasm/sat_sub_u64@0.0.0"],
    ["rotl", "wasm32-core", "math-wasm/rotl_u64@0.0.0"],
    ["rotr", "wasm32-core", "math-wasm/rotr_u64@0.0.0"],
    ["clz", "wasm32-core", "math-wasm/clz_u64@0.0.0"],
    ["ctz", "wasm32-core", "math-wasm/ctz_u64@0.0.0"],
    ["isqrt", "wasm32-core", "math-wasm/isqrt_u32@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", target, "--compact"]);
    assert.equal(sRes.status, 0, `${q} (${target}): ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} (${target}) top match`);
  }

  for (const [id, target, expectedId] of [
    ["crypto/chacha20_qr", "wasm32-browser", "crypto-wasm/chacha20_qr@0.0.0"],
    ["codec/b64_is_valid", "wasm32-core", "codec-wasm/b64_is_valid@0.0.0"],
    ["math/clz_u64", "wasm32-core", "math-wasm/clz_u64@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", target, "--compact"]);
    assert.equal(show.status, 0, `show ${id} (${target}): ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, target);
  }
});
