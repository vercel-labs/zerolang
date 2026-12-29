import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const P5B_SIMD128 = [
  { id: "core-wasm/memchr_simd128", dir: "catalog/core/memchr_simd128@0.0.0/wasm32", hex: "src/wasm32/memchr_simd128.hex", target: "wasm32-core", minCases: 10 },
  { id: "core-wasm/strnlen_simd128", dir: "catalog/core/strnlen_simd128@0.0.0/wasm32", hex: "src/wasm32/strnlen_simd128.hex", target: "wasm32-core", minCases: 10 },
  { id: "core-wasm/count_byte_simd128", dir: "catalog/core/count_byte_simd128@0.0.0/wasm32", hex: "src/wasm32/count_byte_simd128.hex", target: "wasm32-core", minCases: 10 },
  { id: "core-wasm/memcmp_simd128", dir: "catalog/core/memcmp_simd128@0.0.0/wasm32", hex: "src/wasm32/memcmp_simd128.hex", target: "wasm32-browser", minCases: 17 },
  { id: "core-wasm/memeq_simd128", dir: "catalog/core/memeq_simd128@0.0.0/wasm32", hex: "src/wasm32/memeq_simd128.hex", target: "wasm32-browser", minCases: 12 },
] as const;

test("Parity Wave P5b: all 5 wasm32 SIMD128 bundles validate, verify, execute all 59 cases, and fail closed on tamper", () => {
  for (const b of P5B_SIMD128) {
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
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|x0|x1|x2|xmm0|v0)\b/, `${b.id} intent.md has native reg`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p5b-tamper-"));
  try {
    const copy = join(tmp, "memcmp_simd128");
    copyCatalogBundle(join(ROOT, "catalog/core/memcmp_simd128@0.0.0/wasm32"), copy);
    writeFileSync(join(copy, "src/wasm32/memcmp_simd128.hex"), readFileSync(join(copy, "src/wasm32/memcmp_simd128.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P5b: WebAssembly32 SIMD128 search aliases and catalog show resolve vectorized core-wasm bundles", () => {
  for (const [q, target, profile, expected] of [
    ["memchr", "wasm32-core", "zerolang-wasm32-simd-v1", "core-wasm/memchr_simd128@0.0.0"],
    ["strnlen", "wasm32-core", "zerolang-wasm32-simd-v1", "core-wasm/strnlen_simd128@0.0.0"],
    ["count_byte", "wasm32-core", "zerolang-wasm32-simd-v1", "core-wasm/count_byte_simd128@0.0.0"],
    ["memcmp", "wasm32-browser", "zerolang-wasm32-browser-v1", "core-wasm/memcmp_simd128@0.0.0"],
    ["memeq", "wasm32-browser", "zerolang-wasm32-browser-v1", "core-wasm/memeq_simd128@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", target, "--profile", profile, "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.ok(
      sRep.matches.some((m) => m.id === expected),
      `${q} matches: ${JSON.stringify(sRep.matches.map((m) => m.id))}`,
    );
  }

  for (const [id, target] of [
    ["core-wasm/memchr_simd128", "wasm32-core"],
    ["core-wasm/strnlen_simd128", "wasm32-core"],
    ["core-wasm/count_byte_simd128", "wasm32-core"],
    ["core-wasm/memcmp_simd128", "wasm32-browser"],
    ["core-wasm/memeq_simd128", "wasm32-browser"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", target, "--compact"]);
    assert.equal(show.status, 0, `show ${id}: ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, `${id}@0.0.0`);
    assert.equal(rep.target, target);
  }
});
