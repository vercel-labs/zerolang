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

const P1C_ARM64_UTF8 = [
  { id: "utf8-arm64/is_boundary", dir: "catalog/utf8/is_boundary@0.0.0/arm64", hex: "src/aarch64/is_boundary.hex", profile: "zerolang-leaf-arm64-v1", minCases: 9, proved: true },
  { id: "utf8-arm64/count_codepoints", dir: "catalog/utf8/count_codepoints@0.0.0/arm64", hex: "src/aarch64/count_codepoints.hex", profile: "zerolang-leaf-arm64-v1", minCases: 8, proved: true },
  { id: "utf8-arm64/encode_one", dir: "catalog/utf8/encode_one@0.0.0/arm64", hex: "src/aarch64/encode_one.hex", profile: "zerolang-leaf-arm64-v1", minCases: 12, proved: true },
  { id: "utf8-arm64/decode_one", dir: "catalog/utf8/decode_one@0.0.0/arm64", hex: "src/aarch64/decode_one.hex", profile: "zerolang-neon-arm64-v1", minCases: 12, proved: false },
  { id: "utf8-arm64/validate", dir: "catalog/utf8/validate@0.0.0/arm64", hex: "src/aarch64/validate.hex", profile: "zerolang-neon-arm64-v1", minCases: 14, proved: false },
] as const;

const P1C_WASM32_UTF8 = [
  { id: "utf8-wasm/is_boundary", dir: "catalog/utf8/is_boundary@0.0.0/wasm32", hex: "src/wasm32/is_boundary.hex", target: "wasm32-core", func: "is_boundary", minCases: 9, proved: true },
  { id: "utf8-wasm/count_codepoints", dir: "catalog/utf8/count_codepoints@0.0.0/wasm32", hex: "src/wasm32/count_codepoints.hex", target: "wasm32-core", func: "count_codepoints", minCases: 8, proved: false },
  { id: "utf8-wasm/encode_one", dir: "catalog/utf8/encode_one@0.0.0/wasm32", hex: "src/wasm32/encode_one.hex", target: "wasm32-browser", func: "encode_one", minCases: 12, proved: false },
  { id: "utf8-wasm/decode_one", dir: "catalog/utf8/decode_one@0.0.0/wasm32", hex: "src/wasm32/decode_one.hex", target: "wasm32-browser", func: "decode_one", minCases: 12, proved: false },
  { id: "utf8-wasm/validate", dir: "catalog/utf8/validate@0.0.0/wasm32", hex: "src/wasm32/validate.hex", target: "wasm32-browser", func: "validate", minCases: 14, proved: false },
] as const;

test("Parity Wave P1c: all 5 utf8-arm64 and 5 utf8-wasm bundles validate, verify, execute all cases, and fail closed on tamper", () => {
  for (const b of P1C_ARM64_UTF8) {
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
    assert.doesNotMatch(intentText, /\b(rdi|rsi|rdx|rcx|rax|edi|esi)\b/, `${b.id} intent.md has x86-64 reg`);
  }

  for (const b of P1C_WASM32_UTF8) {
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

  // Tamper refusal on both arches
  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p1c-tamper-"));
  try {
    const aCopy = join(tmp, "encode_one_arm64");
    copyCatalogBundle(join(ROOT, "catalog/utf8/encode_one@0.0.0/arm64"), aCopy);
    writeFileSync(join(aCopy, "src/aarch64/encode_one.hex"), readFileSync(join(aCopy, "src/aarch64/encode_one.hex"), "utf8") + "\n; tamper\n", "utf8");
    const aBad = runCli(["catalog", "validate", "--dir", aCopy, "--json"]);
    assert.equal(aBad.status, 1);
    assert.equal((JSON.parse(aBad.stdout) as { code: string }).code, "catalog-digest-mismatch");

    const wCopy = join(tmp, "encode_one_wasm");
    copyCatalogBundle(join(ROOT, "catalog/utf8/encode_one@0.0.0/wasm32"), wCopy);
    writeFileSync(join(wCopy, "src/wasm32/encode_one.hex"), readFileSync(join(wCopy, "src/wasm32/encode_one.hex"), "utf8") + "\n; tamper\n", "utf8");
    const wBad = runCli(["catalog", "validate", "--dir", wCopy, "--json"]);
    assert.equal(wBad.status, 1);
    assert.equal((JSON.parse(wBad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Parity Wave P1c: Tier P2 utf8-arm64 and utf8-wasm bundles prove functionally under Z3", { skip: !HAS_Z3 }, () => {
  for (const b of P1C_ARM64_UTF8) {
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

  const tmp = mkdtempSync(join(tmpdir(), "zl-parity-p1c-prove-"));
  try {
    for (const b of P1C_WASM32_UTF8) {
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

test("Parity Wave P1c: cross-arch catalog search and target-aware catalog show resolve utf8-arm64 and utf8-wasm routines", () => {
  for (const [q, target, expected] of [
    ["from_utf8", "linux-aarch64", "utf8-arm64/validate@0.0.0"],
    ["from_utf8", "wasm32-browser", "utf8-wasm/validate@0.0.0"],
    ["runecount", "linux-aarch64", "utf8-arm64/count_codepoints@0.0.0"],
    ["runecount", "wasm32-core", "utf8-wasm/count_codepoints@0.0.0"],
    ["decoderune", "linux-aarch64", "utf8-arm64/decode_one@0.0.0"],
    ["decoderune", "wasm32-browser", "utf8-wasm/decode_one@0.0.0"],
    ["encoderune", "linux-aarch64", "utf8-arm64/encode_one@0.0.0"],
    ["encoderune", "wasm32-browser", "utf8-wasm/encode_one@0.0.0"],
    ["is_char_boundary", "linux-aarch64", "utf8-arm64/is_boundary@0.0.0"],
    ["is_char_boundary", "wasm32-core", "utf8-wasm/is_boundary@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", target, "--compact"]);
    assert.equal(sRes.status, 0, `${q} (${target}): ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} (${target}) top match`);
  }

  for (const [target, expectedId] of [
    ["linux-aarch64", "utf8-arm64/is_boundary@0.0.0"],
    ["wasm32-core", "utf8-wasm/is_boundary@0.0.0"],
    ["wasm32-browser", "utf8-wasm/encode_one@0.0.0"],
  ] as const) {
    const id = expectedId.includes("encode_one") ? "utf8/encode_one" : "utf8/is_boundary";
    const show = runCli(["catalog", "show", "--id", id, "--target", target, "--compact"]);
    assert.equal(show.status, 0, `show ${id} (${target}): ${show.stdout}${show.stderr}`);
    const rep = JSON.parse(show.stdout) as { ok: boolean; id: string; target: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.id, expectedId);
    assert.equal(rep.target, target);
  }
});
