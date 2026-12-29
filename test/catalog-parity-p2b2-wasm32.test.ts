import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const P2B2_WASM32 = [
  { id: "core-wasm/adler32", dir: "catalog/core/adler32@0.0.0/wasm32", hex: "src/wasm32/adler32.hex", target: "wasm32-core", minCases: 10 },
  { id: "core-wasm/crc32", dir: "catalog/core/crc32@0.0.0/wasm32", hex: "src/wasm32/crc32.hex", target: "wasm32-core", minCases: 8 },
  { id: "core-wasm/fnv1a_64", dir: "catalog/core/fnv1a_64@0.0.0/wasm32", hex: "src/wasm32/fnv1a_64.hex", target: "wasm32-core", minCases: 10 },
  { id: "core-wasm/hash64_fast", dir: "catalog/core/hash64_fast@0.0.0/wasm32", hex: "src/wasm32/hash64_fast.hex", target: "wasm32-browser", minCases: 11 },
  { id: "core-wasm/fmt_u64_hex", dir: "catalog/core/fmt_u64_hex@0.0.0/wasm32", hex: "src/wasm32/fmt_u64_hex.hex", target: "wasm32-browser", minCases: 12 },
  { id: "core-wasm/fmt_u64_dec", dir: "catalog/core/fmt_u64_dec@0.0.0/wasm32", hex: "src/wasm32/fmt_u64_dec.hex", target: "wasm32-browser", minCases: 12 },
  { id: "core-wasm/fmt_i64_dec", dir: "catalog/core/fmt_i64_dec@0.0.0/wasm32", hex: "src/wasm32/fmt_i64_dec.hex", target: "wasm32-browser", minCases: 11 },
  { id: "core-wasm/parse_u64_dec", dir: "catalog/core/parse_u64_dec@0.0.0/wasm32", hex: "src/wasm32/parse_u64_dec.hex", target: "wasm32-browser", minCases: 17 },
  { id: "core-wasm/parse_i64_dec", dir: "catalog/core/parse_i64_dec@0.0.0/wasm32", hex: "src/wasm32/parse_i64_dec.hex", target: "wasm32-browser", minCases: 18 },
  { id: "core-wasm/parse_u64_hex", dir: "catalog/core/parse_u64_hex@0.0.0/wasm32", hex: "src/wasm32/parse_u64_hex.hex", target: "wasm32-browser", minCases: 16 },
  { id: "core-wasm/sort_u64", dir: "catalog/core/sort_u64@0.0.0/wasm32", hex: "src/wasm32/sort_u64.hex", target: "wasm32-browser", minCases: 10 },
] as const;

test("Parity Wave P2b-2: all 11 wasm32 core hash/parse/fmt/sort bundles validate, verify, execute all 135 cases, and fail closed on tamper", () => {
  for (const b of P2B2_WASM32) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p2b2-tamper-"));
  try {
    const copy = join(tmp, "sort_u64_wasm");
    copyCatalogBundle(join(ROOT, "catalog/core/sort_u64@0.0.0/wasm32"), copy);
    writeFileSync(join(copy, "src/wasm32/sort_u64.hex"), readFileSync(join(copy, "src/wasm32/sort_u64.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P2b-2: WebAssembly32 Rosetta search aliases and target-aware catalog show resolve core hash/parse/fmt/sort bundles", () => {
  for (const [q, target, expected] of [
    ["adler32", "wasm32-core", "core-wasm/adler32@0.0.0"],
    ["crc32", "wasm32-core", "core-wasm/crc32@0.0.0"],
    ["fnv1a", "wasm32-core", "core-wasm/fnv1a_64@0.0.0"],
    ["strtoull", "wasm32-browser", "core-wasm/parse_u64_dec@0.0.0"],
    ["formatuint", "wasm32-browser", "core-wasm/fmt_u64_dec@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", target, "--compact"]);
    assert.equal(sRes.status, 0, `${q} (${target}): ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} (${target}) top match`);
  }

  const itoaRes = runCli(["catalog", "search", "--q", "itoa", "--target", "wasm32-browser", "--compact"]);
  assert.equal(itoaRes.status, 0);
  const itoaIds = (JSON.parse(itoaRes.stdout) as { ok: boolean; matches: { id: string }[] }).matches.map((m) => m.id);
  assert.ok(itoaIds.includes("core-wasm/fmt_i64_dec@0.0.0"), `itoa matches: ${JSON.stringify(itoaIds)}`);
  assert.ok(itoaIds.includes("core-wasm/fmt_u64_dec@0.0.0"), `itoa matches: ${JSON.stringify(itoaIds)}`);

  for (const [id, target, expectedId] of [
    ["core/crc32", "wasm32-core", "core-wasm/crc32@0.0.0"],
    ["core/parse_i64_dec", "wasm32-browser", "core-wasm/parse_i64_dec@0.0.0"],
    ["core/fmt_u64_dec", "wasm32-browser", "core-wasm/fmt_u64_dec@0.0.0"],
    ["core/sort_u64", "wasm32-browser", "core-wasm/sort_u64@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", target, "--compact"]);
    assert.equal(show.status, 0, `show ${id} (${target}): ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, target);
  }
});
