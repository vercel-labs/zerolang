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

const P2B1_WASM32 = [
  { id: "mem-wasm/be64_load", dir: "catalog/mem/be64_load@0.0.0/wasm32", hex: "src/wasm32/be64_load.hex", target: "wasm32-core", func: "be64_load", minCases: 8, proved: true },
  { id: "mem-wasm/memrchr", dir: "catalog/mem/memrchr@0.0.0/wasm32", hex: "src/wasm32/memrchr.hex", target: "wasm32-core", func: "memrchr", minCases: 9, proved: false },
  { id: "mem-wasm/memzero_explicit", dir: "catalog/mem/memzero_explicit@0.0.0/wasm32", hex: "src/wasm32/memzero_explicit.hex", target: "wasm32-browser", func: "memzero_explicit", minCases: 5, proved: false },
  { id: "buf-wasm/bitset_first_set", dir: "catalog/buf/bitset_first_set@0.0.0/wasm32", hex: "src/wasm32/bitset_first_set.hex", target: "wasm32-core", func: "bitset_first_set", minCases: 9, proved: false },
  { id: "buf-wasm/bitset_popcount", dir: "catalog/buf/bitset_popcount@0.0.0/wasm32", hex: "src/wasm32/bitset_popcount.hex", target: "wasm32-core", func: "bitset_popcount", minCases: 7, proved: false },
  { id: "buf-wasm/u64_max", dir: "catalog/buf/u64_max@0.0.0/wasm32", hex: "src/wasm32/u64_max.hex", target: "wasm32-browser", func: "u64_max", minCases: 8, proved: false },
  { id: "sort-wasm/bsearch_u8", dir: "catalog/sort/bsearch_u8@0.0.0/wasm32", hex: "src/wasm32/bsearch_u8.hex", target: "wasm32-core", func: "bsearch_u8", minCases: 10, proved: false },
  { id: "sort-wasm/is_sorted_u8", dir: "catalog/sort/is_sorted_u8@0.0.0/wasm32", hex: "src/wasm32/is_sorted_u8.hex", target: "wasm32-core", func: "is_sorted_u8", minCases: 7, proved: false },
  { id: "core-wasm/strlen", dir: "catalog/core/strlen@0.0.0/wasm32", hex: "src/wasm32/strlen.hex", target: "wasm32-core", func: "strlen", minCases: 10, proved: false },
  { id: "core-wasm/find_byte", dir: "catalog/core/find_byte@0.0.0/wasm32", hex: "src/wasm32/find_byte.hex", target: "wasm32-core", func: "find_byte", minCases: 10, proved: false },
  { id: "core-wasm/memchr", dir: "catalog/core/memchr@0.0.0/wasm32", hex: "src/wasm32/memchr.hex", target: "wasm32-core", func: "memchr", minCases: 10, proved: false },
  { id: "core-wasm/memcmp", dir: "catalog/core/memcmp@0.0.0/wasm32", hex: "src/wasm32/memcmp.hex", target: "wasm32-browser", func: "memcmp", minCases: 16, proved: false },
  { id: "core-wasm/memcpy", dir: "catalog/core/memcpy@0.0.0/wasm32", hex: "src/wasm32/memcpy.hex", target: "wasm32-browser", func: "memcpy", minCases: 12, proved: false },
  { id: "core-wasm/memmove", dir: "catalog/core/memmove@0.0.0/wasm32", hex: "src/wasm32/memmove.hex", target: "wasm32-browser", func: "memmove", minCases: 15, proved: false },
  { id: "core-wasm/memset", dir: "catalog/core/memset@0.0.0/wasm32", hex: "src/wasm32/memset.hex", target: "wasm32-browser", func: "memset", minCases: 10, proved: false },
  { id: "core-wasm/span_eq", dir: "catalog/core/span_eq@0.0.0/wasm32", hex: "src/wasm32/span_eq.hex", target: "wasm32-browser", func: "span_eq", minCases: 15, proved: false },
] as const;

test("Parity Wave P2b-1: all 16 wasm32 mem/buf/sort/core bundles validate, verify, execute all 146 cases, and fail closed on tamper", () => {
  for (const b of P2B1_WASM32) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p2b1-tamper-"));
  try {
    const copy = join(tmp, "memmove_wasm");
    copyCatalogBundle(join(ROOT, "catalog/core/memmove@0.0.0/wasm32"), copy);
    writeFileSync(join(copy, "src/wasm32/memmove.hex"), readFileSync(join(copy, "src/wasm32/memmove.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P2b-1: Tier P2 mem-wasm/be64_load proves functionally under Z3", { skip: !HAS_Z3 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p2b1-prove-"));
  try {
    for (const b of P2B1_WASM32) {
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

test("Parity Wave P2b-1: WebAssembly32 Rosetta search aliases and target-aware catalog show resolve mem/buf/sort/core bundles", () => {
  for (const [q, target, expected] of [
    ["be64", "wasm32-core", "mem-wasm/be64_load@0.0.0"],
    ["memrchr", "wasm32-core", "mem-wasm/memrchr@0.0.0"],
    ["explicit_bzero", "wasm32-browser", "mem-wasm/memzero_explicit@0.0.0"],
    ["ffs", "wasm32-core", "buf-wasm/bitset_first_set@0.0.0"],
    ["popcount", "wasm32-core", "buf-wasm/bitset_popcount@0.0.0"],
    ["bsearch", "wasm32-core", "sort-wasm/bsearch_u8@0.0.0"],
    ["is_sorted", "wasm32-core", "sort-wasm/is_sorted_u8@0.0.0"],
    ["strlen", "wasm32-core", "core-wasm/strlen@0.0.0"],
    ["memcpy", "wasm32-browser", "core-wasm/memcpy@0.0.0"],
    ["memmove", "wasm32-browser", "core-wasm/memmove@0.0.0"],
    ["memset", "wasm32-browser", "core-wasm/memset@0.0.0"],
    ["memcmp", "wasm32-browser", "core-wasm/memcmp@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", target, "--compact"]);
    assert.equal(sRes.status, 0, `${q} (${target}): ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} (${target}) top match`);
  }

  for (const [id, target, expectedId] of [
    ["mem/be64_load", "wasm32-core", "mem-wasm/be64_load@0.0.0"],
    ["core/memcpy", "wasm32-browser", "core-wasm/memcpy@0.0.0"],
    ["buf/u64_max", "wasm32-browser", "buf-wasm/u64_max@0.0.0"],
    ["sort/bsearch_u8", "wasm32-core", "sort-wasm/bsearch_u8@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", target, "--compact"]);
    assert.equal(show.status, 0, `show ${id} (${target}): ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, target);
  }
});
