import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogContract, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P2A1_ARM64 = [
  { id: "mem-arm64/be64_load", dir: "catalog/mem/be64_load@0.0.0/arm64", hex: "src/aarch64/be64_load.hex", minCases: 8, proved: true },
  { id: "mem-arm64/memrchr", dir: "catalog/mem/memrchr@0.0.0/arm64", hex: "src/aarch64/memrchr.hex", minCases: 9, proved: true },
  { id: "mem-arm64/memzero_explicit", dir: "catalog/mem/memzero_explicit@0.0.0/arm64", hex: "src/aarch64/memzero_explicit.hex", minCases: 5, proved: true },
  { id: "buf-arm64/bitset_first_set", dir: "catalog/buf/bitset_first_set@0.0.0/arm64", hex: "src/aarch64/bitset_first_set.hex", minCases: 9, proved: true },
  { id: "buf-arm64/bitset_popcount", dir: "catalog/buf/bitset_popcount@0.0.0/arm64", hex: "src/aarch64/bitset_popcount.hex", minCases: 7, proved: true },
  { id: "buf-arm64/u64_max", dir: "catalog/buf/u64_max@0.0.0/arm64", hex: "src/aarch64/u64_max.hex", minCases: 6, proved: true },
  { id: "sort-arm64/bsearch_u8", dir: "catalog/sort/bsearch_u8@0.0.0/arm64", hex: "src/aarch64/bsearch_u8.hex", minCases: 10, proved: false },
  { id: "sort-arm64/is_sorted_u8", dir: "catalog/sort/is_sorted_u8@0.0.0/arm64", hex: "src/aarch64/is_sorted_u8.hex", minCases: 7, proved: true },
  { id: "core-arm64/strlen", dir: "catalog/core/strlen@0.0.0/arm64", hex: "src/aarch64/strlen.hex", minCases: 10, proved: true },
  { id: "core-arm64/find_byte", dir: "catalog/core/find_byte@0.0.0/arm64", hex: "src/aarch64/find_byte.hex", minCases: 10, proved: true },
  { id: "core-arm64/memchr", dir: "catalog/core/memchr@0.0.0/arm64", hex: "src/aarch64/memchr.hex", minCases: 10, proved: true },
  { id: "core-arm64/memcmp", dir: "catalog/core/memcmp@0.0.0/arm64", hex: "src/aarch64/memcmp.hex", minCases: 12, proved: true },
  { id: "core-arm64/memcpy", dir: "catalog/core/memcpy@0.0.0/arm64", hex: "src/aarch64/memcpy.hex", minCases: 10, proved: true },
  { id: "core-arm64/memmove", dir: "catalog/core/memmove@0.0.0/arm64", hex: "src/aarch64/memmove.hex", minCases: 13, proved: false },
  { id: "core-arm64/memset", dir: "catalog/core/memset@0.0.0/arm64", hex: "src/aarch64/memset.hex", minCases: 10, proved: true },
  { id: "core-arm64/span_eq", dir: "catalog/core/span_eq@0.0.0/arm64", hex: "src/aarch64/span_eq.hex", minCases: 11, proved: true },
] as const;

test("Parity Wave P2a-1: all 16 arm64 mem/buf/sort/core bundles validate, verify, execute all 146 cases, and fail closed on tamper", () => {
  for (const b of P2A1_ARM64) {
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
    assert.doesNotMatch(intentText, /Preserves all GPRs except|Input parameter registers .* are preserved/i, `${b.id} intent.md contradicts contract clobbers`);
    const sizeMatch = /Code size:\s*(\d+)\s*bytes/.exec(intentText);
    if (sizeMatch) {
      const cBytes = (readCatalogContract(join(ROOT, b.dir)) as { code_bytes: number }).code_bytes;
      assert.equal(Number(sizeMatch[1]), cBytes, `${b.id} intent.md code size mismatch`);
    }
  }

  // Tamper refusal
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p2a1-tamper-"));
  try {
    const copy = join(tmp, "memcpy_arm64");
    copyCatalogBundle(join(ROOT, "catalog/core/memcpy@0.0.0/arm64"), copy);
    writeFileSync(join(copy, "src/aarch64/memcpy.hex"), readFileSync(join(copy, "src/aarch64/memcpy.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P2a-1: negative AArch64 verifier checks refuse unguarded masked index and unguarded ptr+int access", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p2a1-neg-"));
  try {
    // 1. Masked index without `cmp x6, x1; b.hs` guard must fail closed even with `and x6, x6, #0xffff`
    const unguardedIdxHex = join(tmp, "unguarded_idx.hex");
    writeFileSync(
      unguardedIdxHex,
      [
        "0000: c6 3c 40 92 ; and x6, x6, #0xffff",
        "0004: 00 68 66 38 ; ldrb w0, [x0, x6]",
        "0008: c0 03 5f d6 ; ret",
      ].join("\n") + "\n",
      "utf8",
    );
    const badIdx = runCli([
      "verify-leaf",
      "--target",
      "linux-aarch64",
      "--profile",
      "zerolang-leaf-arm64-v1",
      "--file",
      unguardedIdxHex,
      "--contract",
      "catalog/sort/bsearch_u8@0.0.0/arm64",
      "--json",
    ]);
    assert.notEqual(badIdx.status, 0);
    assert.equal((JSON.parse(badIdx.stdout) as { ok: boolean }).ok, false);

    // 2. Adding an unbounded register to a pointer without proving the index bound must fail closed
    const badPtrHex = join(tmp, "bad_ptr_add.hex");
    writeFileSync(
      badPtrHex,
      [
        "0000: 00 00 03 8b ; add x0, x0, x3",
        "0004: c0 03 5f d6 ; ret",
      ].join("\n") + "\n",
      "utf8",
    );
    const badPtr = runCli([
      "verify-leaf",
      "--target",
      "linux-aarch64",
      "--profile",
      "zerolang-leaf-arm64-v1",
      "--file",
      badPtrHex,
      "--contract",
      "catalog/core/memchr@0.0.0/arm64",
      "--json",
    ]);
    assert.notEqual(badPtr.status, 0);
    assert.equal((JSON.parse(badPtr.stdout) as { ok: boolean }).ok, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P2a-1: all 14 Tier P2 arm64 bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P2A1_ARM64) {
    if (!b.proved) continue;
    const pr = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--profile",
      "zerolang-leaf-arm64-v1",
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

test("Parity Wave P2a-1: AArch64 Rosetta search aliases and target-aware catalog show resolve mem/buf/sort/core bundles", () => {
  for (const [q, expected] of [
    ["memcpy", "core-arm64/memcpy@0.0.0"],
    ["memmove", "core-arm64/memmove@0.0.0"],
    ["memset", "core-arm64/memset@0.0.0"],
    ["memcmp", "core-arm64/memcmp@0.0.0"],
    ["strlen", "core-arm64/strlen@0.0.0"],
    ["memrchr", "mem-arm64/memrchr@0.0.0"],
    ["explicit_bzero", "mem-arm64/memzero_explicit@0.0.0"],
    ["be64", "mem-arm64/be64_load@0.0.0"],
    ["popcount", "buf-arm64/bitset_popcount@0.0.0"],
    ["ffs", "buf-arm64/bitset_first_set@0.0.0"],
    ["bsearch", "sort-arm64/bsearch_u8@0.0.0"],
    ["is_sorted", "sort-arm64/is_sorted_u8@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-aarch64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }

  for (const [id, expectedId] of [
    ["core/memcpy", "core-arm64/memcpy@0.0.0"],
    ["mem/be64_load", "mem-arm64/be64_load@0.0.0"],
    ["buf/u64_max", "buf-arm64/u64_max@0.0.0"],
    ["sort/bsearch_u8", "sort-arm64/bsearch_u8@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", "linux-aarch64", "--compact"]);
    assert.equal(show.status, 0, `show ${id}: ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, "linux-aarch64");
  }
});
