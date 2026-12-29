import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogContract, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P3A_ARM64 = [
  { id: "crypto-arm64/chacha20_qr", dir: "catalog/crypto/chacha20_qr@0.0.0/arm64", hex: "src/aarch64/chacha20_qr.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "crypto-arm64/ct_memeq", dir: "catalog/crypto/ct_memeq@0.0.0/arm64", hex: "src/aarch64/ct_memeq.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "crypto-arm64/ct_memzero", dir: "catalog/crypto/ct_memzero@0.0.0/arm64", hex: "src/aarch64/ct_memzero.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "crypto-arm64/ct_select_u64", dir: "catalog/crypto/ct_select_u64@0.0.0/arm64", hex: "src/aarch64/ct_select_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "crypto-arm64/ct_is_zero", dir: "catalog/crypto/ct_is_zero@0.0.0/arm64", hex: "src/aarch64/ct_is_zero.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "codec-arm64/b64_is_valid", dir: "catalog/codec/b64_is_valid@0.0.0/arm64", hex: "src/aarch64/b64_is_valid.hex", profile: "zerolang-leaf-arm64-v1", minCases: 11, proved: false },
  { id: "codec-arm64/csv_next_field_len", dir: "catalog/codec/csv_next_field_len@0.0.0/arm64", hex: "src/aarch64/csv_next_field_len.hex", profile: "zerolang-leaf-arm64-v1", minCases: 13, proved: false },
  { id: "codec-arm64/url_percent_valid", dir: "catalog/codec/url_percent_valid@0.0.0/arm64", hex: "src/aarch64/url_percent_valid.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: false },
  { id: "math-arm64/sat_add_u64", dir: "catalog/math/sat_add_u64@0.0.0/arm64", hex: "src/aarch64/sat_add_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "math-arm64/sat_sub_u64", dir: "catalog/math/sat_sub_u64@0.0.0/arm64", hex: "src/aarch64/sat_sub_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "math-arm64/rotl_u64", dir: "catalog/math/rotl_u64@0.0.0/arm64", hex: "src/aarch64/rotl_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "math-arm64/rotr_u64", dir: "catalog/math/rotr_u64@0.0.0/arm64", hex: "src/aarch64/rotr_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 10, proved: true },
  { id: "math-arm64/clz_u64", dir: "catalog/math/clz_u64@0.0.0/arm64", hex: "src/aarch64/clz_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 12, proved: true },
  { id: "math-arm64/ctz_u64", dir: "catalog/math/ctz_u64@0.0.0/arm64", hex: "src/aarch64/ctz_u64.hex", profile: "zerolang-leaf-arm64-v1", minCases: 12, proved: true },
  { id: "math-arm64/isqrt_u32", dir: "catalog/math/isqrt_u32@0.0.0/arm64", hex: "src/aarch64/isqrt_u32.hex", profile: "zerolang-neon-arm64-v1", minCases: 13, proved: false },
] as const;

test("Parity Wave P3a: all 15 arm64 crypto/codec/math bundles validate, verify, execute all 161 cases, and fail closed on tamper", () => {
  for (const b of P3A_ARM64) {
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
    assert.equal(runCli(["fmt", "--target", "linux-aarch64", "--file", hexRel, "--check"]).status, 0);
    const lint = runCli(["lint", "--target", "linux-aarch64", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const intentText = readCatalogIntentForArch(join(ROOT, b.dir));
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|edi|esi|edx|ecx|eax|sil|dil|dl)\b/, `${b.id} intent.md has x86-64 reg`);
    const sizeMatch = /Code size:\s*(\d+)\s*bytes/.exec(intentText);
    if (sizeMatch) {
      const cBytes = (readCatalogContract(join(ROOT, b.dir)) as { code_bytes: number }).code_bytes;
      assert.equal(Number(sizeMatch[1]), cBytes, `${b.id} intent.md code size mismatch`);
    }
  }

  // Negative csel return-range test: joining 0 and 2 fails a 0..1 return range
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p3a-neg-"));
  try {
    const badCselHex = join(tmp, "bad_csel.hex");
    writeFileSync(
      badCselHex,
      [
        "0000: 40 00 80 d2 ; movz x0, #2",
        "0004: 07 00 80 d2 ; movz x7, #0",
        "0008: 3f 00 00 f1 ; cmp x1, #0",
        "000c: 00 00 87 9a ; csel x0, x0, x7, eq",
        "0010: c0 03 5f d6 ; ret",
      ].join("\n") + "\n",
      "utf8",
    );
    const badCsel = runCli([
      "verify-leaf",
      "--target",
      "linux-aarch64",
      "--profile",
      "zerolang-leaf-arm64-v1",
      "--file",
      badCselHex,
      "--contract",
      "catalog/crypto/ct_is_zero@0.0.0/arm64",
      "--json",
    ]);
    assert.notEqual(badCsel.status, 0);
    assert.equal((JSON.parse(badCsel.stdout) as { ok: boolean }).ok, false);

    // Tamper refusal
    const copy = join(tmp, "chacha20_qr_arm64");
    copyCatalogBundle(join(ROOT, "catalog/crypto/chacha20_qr@0.0.0/arm64"), copy);
    writeFileSync(join(copy, "src/aarch64/chacha20_qr.hex"), readFileSync(join(copy, "src/aarch64/chacha20_qr.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P3a: all 11 Tier P2 arm64 crypto and math bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P3A_ARM64) {
    if (!b.proved) continue;
    const pr = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--profile",
      b.profile,
      "--hex",
      join(b.dir, "code.hex"),
      "--contract",
      b.dir,
      "--spec",
      join(b.dir, "spec.json"),
      "--hints",
      join(b.dir, "proof/aarch64/proof.json"),
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
    const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
  }
});

test("Parity Wave P3a: AArch64 Rosetta search aliases and target-aware catalog show resolve crypto/codec/math bundles", () => {
  for (const [q, expected] of [
    ["chacha20", "crypto-arm64/chacha20_qr@0.0.0"],
    ["constant_time_compare", "crypto-arm64/ct_memeq@0.0.0"],
    ["base64", "codec-arm64/b64_is_valid@0.0.0"],
    ["csv", "codec-arm64/csv_next_field_len@0.0.0"],
    ["urlencode", "codec-arm64/url_percent_valid@0.0.0"],
    ["saturating_add", "math-arm64/sat_add_u64@0.0.0"],
    ["saturating_sub", "math-arm64/sat_sub_u64@0.0.0"],
    ["rotl", "math-arm64/rotl_u64@0.0.0"],
    ["rotr", "math-arm64/rotr_u64@0.0.0"],
    ["clz", "math-arm64/clz_u64@0.0.0"],
    ["ctz", "math-arm64/ctz_u64@0.0.0"],
    ["isqrt", "math-arm64/isqrt_u32@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-aarch64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }

  const bzeroRes = runCli(["catalog", "search", "--q", "explicit_bzero", "--target", "linux-aarch64", "--compact"]);
  assert.equal(bzeroRes.status, 0, `explicit_bzero: ${bzeroRes.stdout}${bzeroRes.stderr}`);
  const bzeroRep = JSON.parse(bzeroRes.stdout) as { ok: boolean; matches: { id: string }[] };
  assert.equal(bzeroRep.ok, true);
  assert.ok(
    bzeroRep.matches.some((m) => m.id === "crypto-arm64/ct_memzero@0.0.0"),
    `explicit_bzero matches: ${JSON.stringify(bzeroRep.matches.map((m) => m.id))}`,
  );

  for (const [id, expectedId] of [
    ["crypto/ct_memeq", "crypto-arm64/ct_memeq@0.0.0"],
    ["codec/b64_is_valid", "codec-arm64/b64_is_valid@0.0.0"],
    ["math/clz_u64", "math-arm64/clz_u64@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", "linux-aarch64", "--compact"]);
    assert.equal(show.status, 0, `show ${id}: ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, "linux-aarch64");
  }
});
