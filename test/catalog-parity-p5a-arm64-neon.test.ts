import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const P5A_NEON = [
  { id: "core-arm64/memchr_neon", dir: "catalog/core/memchr_neon@0.0.0/arm64", hex: "src/aarch64/memchr_neon.hex", minCases: 10 },
  { id: "core-arm64/memcmp_neon", dir: "catalog/core/memcmp_neon@0.0.0/arm64", hex: "src/aarch64/memcmp_neon.hex", minCases: 16 },
  { id: "core-arm64/strnlen_neon", dir: "catalog/core/strnlen_neon@0.0.0/arm64", hex: "src/aarch64/strnlen_neon.hex", minCases: 10 },
  { id: "core-arm64/memeq_neon", dir: "catalog/core/memeq_neon@0.0.0/arm64", hex: "src/aarch64/memeq_neon.hex", minCases: 10 },
  { id: "core-arm64/count_byte_neon", dir: "catalog/core/count_byte_neon@0.0.0/arm64", hex: "src/aarch64/count_byte_neon.hex", minCases: 10 },
] as const;

test("Parity Wave P5a: all 5 arm64 NEON SIMD bundles validate, verify, execute all 52 cases, and fail closed on tamper or preserved SIMD clobber", () => {
  for (const b of P5A_NEON) {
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
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|xmm0|ymm0)\b/, `${b.id} intent.md has x86 reg`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p5a-neg-"));
  try {
    // Negative 1: digest tamper fails closed.
    const copy = join(tmp, "memchr_neon_tamper");
    copyCatalogBundle(join(ROOT, "catalog/core/memchr_neon@0.0.0/arm64"), copy);
    writeFileSync(join(copy, "src/aarch64/memchr_neon.hex"), readFileSync(join(copy, "src/aarch64/memchr_neon.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");

    // Negative 2: writing callee-saved v8 without saving fails closed under verify-leaf.
    const clobCopy = join(tmp, "memeq_neon_v8");
    copyCatalogBundle(join(ROOT, "catalog/core/memeq_neon@0.0.0/arm64"), clobCopy);
    const clobHexPath = join(clobCopy, "src/aarch64/memeq_neon.hex");
    const clobHex = readFileSync(clobHexPath, "utf8").replace("00 68 e3 3c ; ldr q0, [x0, x3]", "08 68 e3 3c ; ldr q8, [x0, x3]");
    assert.notEqual(clobHex, readFileSync(clobHexPath, "utf8"));
    writeFileSync(clobHexPath, clobHex, "utf8");
    const clobRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", clobHexPath, "--contract", join(clobCopy, "contract.json"), "--json"]);
    assert.equal(clobRes.status, 1, `expected v8 clobber refusal: ${clobRes.stdout}${clobRes.stderr}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P5a: AArch64 NEON search aliases and catalog show resolve vectorized core-arm64 bundles", () => {
  for (const [q, expected] of [
    ["memchr", "core-arm64/memchr_neon@0.0.0"],
    ["memcmp", "core-arm64/memcmp_neon@0.0.0"],
    ["strnlen", "core-arm64/strnlen_neon@0.0.0"],
    ["memeq", "core-arm64/memeq_neon@0.0.0"],
    ["count_byte", "core-arm64/count_byte_neon@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.ok(
      sRep.matches.some((m) => m.id === expected),
      `${q} matches: ${JSON.stringify(sRep.matches.map((m) => m.id))}`,
    );
  }

  for (const id of [
    "core-arm64/memchr_neon",
    "core-arm64/memcmp_neon",
    "core-arm64/strnlen_neon",
    "core-arm64/memeq_neon",
    "core-arm64/count_byte_neon",
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", "linux-aarch64", "--compact"]);
    assert.equal(show.status, 0, `show ${id}: ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, `${id}@0.0.0`);
    assert.equal(rep.target, "linux-aarch64");
  }
});
