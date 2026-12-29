import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli, copyCatalogBundle, readCatalogIntentForArch } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P4A_ARM64 = [
  { id: "json-arm64/skip_ws", dir: "catalog/json/skip_ws@0.0.0/arm64", hex: "src/aarch64/skip_ws.hex", minCases: 13, proved: true },
  { id: "json-arm64/classify_token", dir: "catalog/json/classify_token@0.0.0/arm64", hex: "src/aarch64/classify_token.hex", minCases: 18, proved: true },
  { id: "json-arm64/is_literal", dir: "catalog/json/is_literal@0.0.0/arm64", hex: "src/aarch64/is_literal.hex", minCases: 16, proved: false },
  { id: "json-arm64/string_end", dir: "catalog/json/string_end@0.0.0/arm64", hex: "src/aarch64/string_end.hex", minCases: 16, proved: false },
  { id: "json-arm64/number_end", dir: "catalog/json/number_end@0.0.0/arm64", hex: "src/aarch64/number_end.hex", minCases: 18, proved: false },
  { id: "http-arm64/req_line_method", dir: "catalog/http/req_line_method@0.0.0/arm64", hex: "src/aarch64/req_line_method.hex", minCases: 14, proved: false },
  { id: "http-arm64/eoh_scan", dir: "catalog/http/eoh_scan@0.0.0/arm64", hex: "src/aarch64/eoh_scan.hex", minCases: 12, proved: false },
  { id: "http-arm64/chunk_size_parse", dir: "catalog/http/chunk_size_parse@0.0.0/arm64", hex: "src/aarch64/chunk_size_parse.hex", minCases: 15, proved: false },
  { id: "time-arm64/is_leap_year", dir: "catalog/time/is_leap_year@0.0.0/arm64", hex: "src/aarch64/is_leap_year.hex", minCases: 16, proved: false },
  { id: "time-arm64/rfc3339_date_valid", dir: "catalog/time/rfc3339_date_valid@0.0.0/arm64", hex: "src/aarch64/rfc3339_date_valid.hex", minCases: 18, proved: false },
  { id: "net-arm64/ipv4_parse", dir: "catalog/net/ipv4_parse@0.0.0/arm64", hex: "src/aarch64/ipv4_parse.hex", minCases: 17, proved: false },
  { id: "codec-arm64/hex_is_valid", dir: "catalog/codec/hex_is_valid@0.0.0/arm64", hex: "src/aarch64/hex_is_valid.hex", minCases: 11, proved: true },
  { id: "compress-arm64/zlib_hdr_valid", dir: "catalog/compress/zlib_hdr_valid@0.0.0/arm64", hex: "src/aarch64/zlib_hdr_valid.hex", minCases: 12, proved: true },
  { id: "compress-arm64/gzip_hdr_len", dir: "catalog/compress/gzip_hdr_len@0.0.0/arm64", hex: "src/aarch64/gzip_hdr_len.hex", minCases: 13, proved: false },
  { id: "compress-arm64/deflate_stored_hdr_check", dir: "catalog/compress/deflate_stored_hdr_check@0.0.0/arm64", hex: "src/aarch64/deflate_stored_hdr_check.hex", minCases: 11, proved: true },
  { id: "compress-arm64/deflate_stored_decode", dir: "catalog/compress/deflate_stored_decode@0.0.0/arm64", hex: "src/aarch64/deflate_stored_decode.hex", minCases: 10, proved: false },
  { id: "compress-arm64/deflate_stored_encode", dir: "catalog/compress/deflate_stored_encode@0.0.0/arm64", hex: "src/aarch64/deflate_stored_encode.hex", minCases: 10, proved: false },
  { id: "compress-arm64/lz77_match_len", dir: "catalog/compress/lz77_match_len@0.0.0/arm64", hex: "src/aarch64/lz77_match_len.hex", minCases: 10, proved: true },
] as const;

test("Parity Wave P4a: all 18 arm64 json/http/time/net/codec/compress bundles validate, verify, execute all 250 cases, and fail closed on tamper", () => {
  for (const b of P4A_ARM64) {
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
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|edi|esi|sil)\b/, `${b.id} intent.md has x86 reg`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p4a-tamper-"));
  try {
    const copy = join(tmp, "ipv4_parse_arm64");
    copyCatalogBundle(join(ROOT, "catalog/net/ipv4_parse@0.0.0/arm64"), copy);
    writeFileSync(join(copy, "src/aarch64/ipv4_parse.hex"), readFileSync(join(copy, "src/aarch64/ipv4_parse.hex"), "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");

    // Negative verifier check: shifting `add x5, x3, #5` -> `add x5, x3, #6` writes 1 byte past `src_len + 5` and must fail closed.
    const oobCopy = join(tmp, "deflate_stored_encode_oob");
    copyCatalogBundle(join(ROOT, "catalog/compress/deflate_stored_encode@0.0.0/arm64"), oobCopy);
    const oobHexPath = join(oobCopy, "src/aarch64/deflate_stored_encode.hex");
    const oobHex = readFileSync(oobHexPath, "utf8").replace("65 14 00 91 ; add x5, x3, #5", "65 18 00 91 ; add x5, x3, #6");
    assert.notEqual(oobHex, readFileSync(oobHexPath, "utf8"));
    writeFileSync(oobHexPath, oobHex, "utf8");
    const oobRes = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", oobHexPath, "--contract", join(oobCopy, "contract.json"), "--json"]);
    assert.equal(oobRes.status, 1, `expected OOB refusal: ${oobRes.stdout}${oobRes.stderr}`);
    assert.equal((JSON.parse(oobRes.stdout) as { ok: boolean; code: string }).code, "illegal-memory-access");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P4a: all 6 Tier P2 arm64 bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P4A_ARM64) {
    if (!b.proved) continue;
    const pr = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--hex",
      join(b.dir, "code.hex"),
      "--spec",
      join(b.dir, "spec.json"),
      "--hints",
      join(b.dir, "proof/aarch64/proof.json"),
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
    const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
  }
});

test("Parity Wave P4a: AArch64 Rosetta search aliases and target-aware catalog show resolve json/http/time/net/codec/compress bundles", () => {
  for (const [q, expected] of [
    ["json_ws", "json-arm64/skip_ws@0.0.0"],
    ["json_token", "json-arm64/classify_token@0.0.0"],
    ["json_literal", "json-arm64/is_literal@0.0.0"],
    ["json_string", "json-arm64/string_end@0.0.0"],
    ["json_number", "json-arm64/number_end@0.0.0"],
    ["http_method", "http-arm64/req_line_method@0.0.0"],
    ["http_eoh", "http-arm64/eoh_scan@0.0.0"],
    ["chunk_size", "http-arm64/chunk_size_parse@0.0.0"],
    ["ipv4", "net-arm64/ipv4_parse@0.0.0"],
    ["rfc3339", "time-arm64/rfc3339_date_valid@0.0.0"],
    ["leap_year", "time-arm64/is_leap_year@0.0.0"],
    ["hex", "codec-arm64/hex_is_valid@0.0.0"],
    ["zlib", "compress-arm64/zlib_hdr_valid@0.0.0"],
    ["gzip", "compress-arm64/gzip_hdr_len@0.0.0"],
    ["lz77", "compress-arm64/lz77_match_len@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-aarch64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }

  for (const [id, expectedId] of [
    ["json/string_end", "json-arm64/string_end@0.0.0"],
    ["http/eoh_scan", "http-arm64/eoh_scan@0.0.0"],
    ["net/ipv4_parse", "net-arm64/ipv4_parse@0.0.0"],
    ["compress/deflate_stored_encode", "compress-arm64/deflate_stored_encode@0.0.0"],
  ] as const) {
    const show = runCli(["catalog", "show", "--id", id, "--target", "linux-aarch64", "--compact"]);
    assert.equal(show.status, 0, `show ${id}: ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, "linux-aarch64");
  }
});
