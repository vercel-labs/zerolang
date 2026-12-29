import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogContract, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const P4B_WASM32 = [
  { id: "json-wasm/classify_token", dir: "catalog/json/classify_token@0.0.0/wasm32", hex: "src/wasm32/classify_token.hex", minCases: 18 },
  { id: "json-wasm/is_literal", dir: "catalog/json/is_literal@0.0.0/wasm32", hex: "src/wasm32/is_literal.hex", minCases: 16 },
  { id: "json-wasm/string_end", dir: "catalog/json/string_end@0.0.0/wasm32", hex: "src/wasm32/string_end.hex", minCases: 16 },
  { id: "json-wasm/number_end", dir: "catalog/json/number_end@0.0.0/wasm32", hex: "src/wasm32/number_end.hex", minCases: 18 },
  { id: "http-wasm/req_line_method", dir: "catalog/http/req_line_method@0.0.0/wasm32", hex: "src/wasm32/req_line_method.hex", minCases: 14 },
  { id: "http-wasm/eoh_scan", dir: "catalog/http/eoh_scan@0.0.0/wasm32", hex: "src/wasm32/eoh_scan.hex", minCases: 12 },
  { id: "http-wasm/chunk_size_parse", dir: "catalog/http/chunk_size_parse@0.0.0/wasm32", hex: "src/wasm32/chunk_size_parse.hex", minCases: 15 },
  { id: "time-wasm/rfc3339_date_valid", dir: "catalog/time/rfc3339_date_valid@0.0.0/wasm32", hex: "src/wasm32/rfc3339_date_valid.hex", minCases: 18 },
  { id: "net-wasm/ipv4_parse", dir: "catalog/net/ipv4_parse@0.0.0/wasm32", hex: "src/wasm32/ipv4_parse.hex", minCases: 17 },
  { id: "compress-wasm/zlib_hdr_valid", dir: "catalog/compress/zlib_hdr_valid@0.0.0/wasm32", hex: "src/wasm32/zlib_hdr_valid.hex", minCases: 12 },
  { id: "compress-wasm/gzip_hdr_len", dir: "catalog/compress/gzip_hdr_len@0.0.0/wasm32", hex: "src/wasm32/gzip_hdr_len.hex", minCases: 13 },
  { id: "compress-wasm/deflate_stored_hdr_check", dir: "catalog/compress/deflate_stored_hdr_check@0.0.0/wasm32", hex: "src/wasm32/deflate_stored_hdr_check.hex", minCases: 11 },
  { id: "compress-wasm/deflate_stored_decode", dir: "catalog/compress/deflate_stored_decode@0.0.0/wasm32", hex: "src/wasm32/deflate_stored_decode.hex", minCases: 12 },
  { id: "compress-wasm/deflate_stored_encode", dir: "catalog/compress/deflate_stored_encode@0.0.0/wasm32", hex: "src/wasm32/deflate_stored_encode.hex", minCases: 12 },
  { id: "compress-wasm/lz77_match_len", dir: "catalog/compress/lz77_match_len@0.0.0/wasm32", hex: "src/wasm32/lz77_match_len.hex", minCases: 12 },
] as const;

test("Parity Wave P4b: all 15 wasm32 json/http/time/net/compress bundles validate, verify, execute all 216 cases, and fail closed on tamper", () => {
  for (const b of P4B_WASM32) {
    const contract = readCatalogContract(join(ROOT, b.dir)) as { target: string };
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
    assert.equal(runCli(["fmt", "--target", contract.target, "--file", hexRel, "--check"]).status, 0);
    const lint = runCli(["lint", "--target", contract.target, "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const wVal = runCli(["validate-wasm", "--file", hexRel, "--json"]);
    assert.equal(wVal.status, 0);
    assert.equal((JSON.parse(wVal.stdout) as { ok: boolean }).ok, true);

    const intentText = readCatalogIntentForArch(join(ROOT, b.dir));
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|edi|esi|x0|x1|x2)\b/, `${b.id} intent.md has native reg`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p4b-tamper-"));
  try {
    const copy = join(tmp, "ipv4_parse_wasm");
    copyCatalogBundle(join(ROOT, "catalog/net/ipv4_parse@0.0.0/wasm32"), copy);
    writeFileSync(join(copy, "src/wasm32/ipv4_parse.hex"), readFileSync(join(copy, "src/wasm32/ipv4_parse.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P4b: WebAssembly32 Rosetta search aliases and target-aware catalog show resolve json/http/time/net/compress bundles", () => {
  for (const [q, target, expected] of [
    ["json_token", "wasm32-core", "json-wasm/classify_token@0.0.0"],
    ["json_literal", "wasm32-core", "json-wasm/is_literal@0.0.0"],
    ["json_string", "wasm32-browser", "json-wasm/string_end@0.0.0"],
    ["json_number", "wasm32-browser", "json-wasm/number_end@0.0.0"],
    ["http_method", "wasm32-browser", "http-wasm/req_line_method@0.0.0"],
    ["http_eoh", "wasm32-core", "http-wasm/eoh_scan@0.0.0"],
    ["chunk_size", "wasm32-core", "http-wasm/chunk_size_parse@0.0.0"],
    ["rfc3339", "wasm32-browser", "time-wasm/rfc3339_date_valid@0.0.0"],
    ["ipv4", "wasm32-core", "net-wasm/ipv4_parse@0.0.0"],
    ["zlib", "wasm32-core", "compress-wasm/zlib_hdr_valid@0.0.0"],
    ["gzip", "wasm32-core", "compress-wasm/gzip_hdr_len@0.0.0"],
    ["lz77", "wasm32-browser", "compress-wasm/lz77_match_len@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", target, "--compact"]);
    assert.equal(sRes.status, 0, `${q} (${target}): ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} (${target}) top match`);
  }

  for (const [id, target, expectedId] of [
    ["json/classify_token", "wasm32-core", "json-wasm/classify_token@0.0.0"],
    ["http/eoh_scan", "wasm32-core", "http-wasm/eoh_scan@0.0.0"],
    ["compress/deflate_stored_encode", "wasm32-browser", "compress-wasm/deflate_stored_encode@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", target, "--compact"]);
    assert.equal(show.status, 0, `show ${id} (${target}): ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, target);
  }
});
