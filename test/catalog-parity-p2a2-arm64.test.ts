import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogContract, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const P2A2_ARM64 = [
  { id: "core-arm64/adler32", dir: "catalog/core/adler32@0.0.0/arm64", hex: "src/aarch64/adler32.hex", minCases: 10 },
  { id: "core-arm64/crc32", dir: "catalog/core/crc32@0.0.0/arm64", hex: "src/aarch64/crc32.hex", minCases: 8 },
  { id: "core-arm64/fnv1a_64", dir: "catalog/core/fnv1a_64@0.0.0/arm64", hex: "src/aarch64/fnv1a_64.hex", minCases: 10 },
  { id: "core-arm64/hash64_fast", dir: "catalog/core/hash64_fast@0.0.0/arm64", hex: "src/aarch64/hash64_fast.hex", minCases: 10 },
  { id: "core-arm64/fmt_u64_hex", dir: "catalog/core/fmt_u64_hex@0.0.0/arm64", hex: "src/aarch64/fmt_u64_hex.hex", minCases: 10 },
  { id: "core-arm64/fmt_u64_dec", dir: "catalog/core/fmt_u64_dec@0.0.0/arm64", hex: "src/aarch64/fmt_u64_dec.hex", minCases: 10 },
  { id: "core-arm64/fmt_i64_dec", dir: "catalog/core/fmt_i64_dec@0.0.0/arm64", hex: "src/aarch64/fmt_i64_dec.hex", minCases: 9 },
  { id: "core-arm64/parse_u64_dec", dir: "catalog/core/parse_u64_dec@0.0.0/arm64", hex: "src/aarch64/parse_u64_dec.hex", minCases: 15 },
  { id: "core-arm64/parse_i64_dec", dir: "catalog/core/parse_i64_dec@0.0.0/arm64", hex: "src/aarch64/parse_i64_dec.hex", minCases: 16 },
  { id: "core-arm64/parse_u64_hex", dir: "catalog/core/parse_u64_hex@0.0.0/arm64", hex: "src/aarch64/parse_u64_hex.hex", minCases: 14 },
  { id: "core-arm64/sort_u64", dir: "catalog/core/sort_u64@0.0.0/arm64", hex: "src/aarch64/sort_u64.hex", minCases: 8 },
] as const;

test("Parity Wave P2a-2: all 11 arm64 core hash/parse/fmt/sort bundles validate, verify, execute all 118 cases, and fail closed on tamper", () => {
  for (const b of P2A2_ARM64) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p2a2-tamper-"));
  try {
    const copy = join(tmp, "crc32_arm64");
    copyCatalogBundle(join(ROOT, "catalog/core/crc32@0.0.0/arm64"), copy);
    writeFileSync(join(copy, "src/aarch64/crc32.hex"), readFileSync(join(copy, "src/aarch64/crc32.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P2a-2: AArch64 Rosetta search aliases and target-aware catalog show resolve core hash/parse/fmt/sort bundles", () => {
  for (const [q, expected] of [
    ["crc32", "core-arm64/crc32@0.0.0"],
    ["adler32", "core-arm64/adler32@0.0.0"],
    ["fnv1a", "core-arm64/fnv1a_64@0.0.0"],
    ["strtoull", "core-arm64/parse_u64_dec@0.0.0"],
    ["formatuint", "core-arm64/fmt_u64_dec@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-aarch64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }

  const itoaRes = runCli(["catalog", "search", "--q", "itoa", "--target", "linux-aarch64", "--compact"]);
  assert.equal(itoaRes.status, 0);
  const itoaIds = (JSON.parse(itoaRes.stdout) as { ok: boolean; matches: { id: string }[] }).matches.map((m) => m.id);
  assert.ok(itoaIds.includes("core-arm64/fmt_i64_dec@0.0.0"), `itoa matches: ${JSON.stringify(itoaIds)}`);
  assert.ok(itoaIds.includes("core-arm64/fmt_u64_dec@0.0.0"), `itoa matches: ${JSON.stringify(itoaIds)}`);

  for (const [id, expectedId] of [
    ["core/crc32", "core-arm64/crc32@0.0.0"],
    ["core/parse_i64_dec", "core-arm64/parse_i64_dec@0.0.0"],
    ["core/fmt_u64_dec", "core-arm64/fmt_u64_dec@0.0.0"],
    ["core/sort_u64", "core-arm64/sort_u64@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", "linux-aarch64", "--compact"]);
    assert.equal(show.status, 0, `show ${id}: ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, "linux-aarch64");
  }
});
