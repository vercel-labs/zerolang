import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { deflateRawSync, inflateRawSync } from "node:zlib";

import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const P3_W2_COMPRESS_BUNDLES = [
  { id: "compress/zlib_hdr_valid", dir: "catalog/compress/x86_64/zlib_hdr_valid@0.0.0", hex: "src/x86_64/zlib_hdr_valid.hex", bytes: 96, minCases: 12 },
  { id: "compress/gzip_hdr_len", dir: "catalog/compress/x86_64/gzip_hdr_len@0.0.0", hex: "src/x86_64/gzip_hdr_len.hex", bytes: 102, minCases: 13 },
  { id: "compress/deflate_stored_hdr_check", dir: "catalog/compress/x86_64/deflate_stored_hdr_check@0.0.0", hex: "src/x86_64/deflate_stored_hdr_check.hex", bytes: 54, minCases: 11 },
  { id: "compress/deflate_stored_decode", dir: "catalog/compress/x86_64/deflate_stored_decode@0.0.0", hex: "src/x86_64/deflate_stored_decode.hex", bytes: 93, minCases: 10 },
  { id: "compress/deflate_stored_encode", dir: "catalog/compress/x86_64/deflate_stored_encode@0.0.0", hex: "src/x86_64/deflate_stored_encode.hex", bytes: 48, minCases: 10 },
  { id: "compress/lz77_match_len", dir: "catalog/compress/x86_64/lz77_match_len@0.0.0", hex: "src/x86_64/lz77_match_len.hex", bytes: 27, minCases: 10 },
] as const;

test("Phase 3 W2: all 6 catalog/compress bundles validate, verify statically, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of P3_W2_COMPRESS_BUNDLES) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, `${b.id} validate: ${val.stdout}${val.stderr}`);
    assert.equal((JSON.parse(val.stdout) as { ok: boolean }).ok, true);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, `${b.id} verify: ${ver.stdout}${ver.stderr}`);
    assert.equal((JSON.parse(ver.stdout) as { ok: boolean }).ok, true);

    const hexRel = join(b.dir, b.hex);
    const fmt = runCli(["fmt", "--file", hexRel, "--check"]);
    assert.equal(fmt.status, 0, `${b.id} fmt --check: ${fmt.stdout}${fmt.stderr}`);

    const lint = runCli(["lint", "--target", "linux-x86_64", "--file", hexRel, "--json"]);
    assert.equal(lint.status, 0, `${b.id} lint: ${lint.stdout}${lint.stderr}`);
    assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

    const parsed = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
    assert.equal(parsed.ok, true);
    if (parsed.ok) assert.equal(parsed.bytes.length, b.bytes);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-p3-w2-compress-tamper-"));
  try {
    const copyDir = join(tmp, "zlib_hdr_valid@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/compress/x86_64/zlib_hdr_valid@0.0.0"), copyDir);
    const hexPath = join(copyDir, "src/x86_64/zlib_hdr_valid.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tamper\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copyDir, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 3 W2: all 6 catalog/compress bundles execute v2 public cases natively and round-trip with node:zlib", () => {
  for (const b of P3_W2_COMPRESS_BUNDLES) {
    const absDir = join(ROOT, b.dir);
    const cRaw = parseJson(readFileSync(join(absDir, "contract.json"), "utf8"));
    const tRaw = parseJson(readFileSync(resolveBundleFileOnDisk(absDir, "tests/public.json")!.path, "utf8"));
    const hRaw = parseHexInput(readFileSync(join(absDir, b.hex), "utf8"));
    assert.equal(cRaw.ok && tRaw.ok && hRaw.ok, true);
    if (!cRaw.ok || !tRaw.ok || !hRaw.ok) continue;
    const contract = validateContract(cRaw.value);
    assert.equal(contract.ok, true);
    if (!contract.ok) continue;

    const report = runPublicCases(b.id, hRaw.bytes, tRaw.value, "linux-x86_64", contract.value);
    if (report.host !== "") continue;
    assert.equal(report.failed, 0, `${b.id}: ${JSON.stringify(report.cases)}`);
    assert.equal(report.skipped, 0, `${b.id}: skipped cases`);
    assert.ok(report.executed >= b.minCases, `${b.id}: expected >=${String(b.minCases)} executed cases`);
  }

  // Cross-verify deflate_stored_encode and deflate_stored_decode directly against node:zlib RFC 1951 stored blocks
  const payloads = [
    Buffer.alloc(0),
    Buffer.from("hello RFC 1951 stored block!"),
    Buffer.from([0x00, 0xff, 0x55, 0xaa, 0x01, 0xfe, 0x80, 0x7f]),
    Buffer.alloc(300, 0x6b),
  ];
  const encDir = join(ROOT, "catalog/compress/x86_64/deflate_stored_encode@0.0.0");
  const decDir = join(ROOT, "catalog/compress/x86_64/deflate_stored_decode@0.0.0");
  const encC = validateContract((parseJson(readFileSync(join(encDir, "contract.json"), "utf8")) as { ok: true; value: never }).value);
  const decC = validateContract((parseJson(readFileSync(join(decDir, "contract.json"), "utf8")) as { ok: true; value: never }).value);
  const encB = parseHexInput(readFileSync(join(encDir, "src/x86_64/deflate_stored_encode.hex"), "utf8"));
  const decB = parseHexInput(readFileSync(join(decDir, "src/x86_64/deflate_stored_decode.hex"), "utf8"));
  assert.equal(encC.ok && decC.ok && encB.ok && decB.ok, true);
  if (encC.ok && decC.ok && encB.ok && decB.ok) {
    const encCases = payloads.map((p, idx) => {
      const nodeStored = deflateRawSync(p, { level: 0 });
      assert.deepEqual(inflateRawSync(nodeStored), p);
      return {
        name: `zlib_enc_${String(idx)}`,
        buffers: { dst: "00".repeat(nodeStored.length), src: p.toString("hex") },
        params: {
          dst: { buffer: "dst", offset: 0, len: nodeStored.length },
          src: { buffer: "src", offset: 0, len: p.length },
          src_len: p.length,
        },
        returns: { out_len: nodeStored.length },
        post: { dst: nodeStored.toString("hex") },
      };
    });
    const encSuite = parseJson(JSON.stringify({ schema: "zerolang-catalog-cases-v2", cases: encCases }));
    assert.equal(encSuite.ok, true);
    if (encSuite.ok) {
      const rep = runPublicCases("compress/deflate_stored_encode", encB.bytes, encSuite.value, "linux-x86_64", encC.value);
      if (rep.host === "") {
        assert.equal(rep.failed, 0, JSON.stringify(rep.cases));
        assert.equal(rep.executed, payloads.length);
      }
    }

    const decCases = payloads.map((p, idx) => {
      const nodeStored = deflateRawSync(p, { level: 0 });
      return {
        name: `zlib_dec_${String(idx)}`,
        buffers: { dst: "00".repeat(nodeStored.length), src: nodeStored.toString("hex") },
        params: {
          dst: { buffer: "dst", offset: 0, len: nodeStored.length },
          src: { buffer: "src", offset: 0, len: nodeStored.length },
          src_len: nodeStored.length,
        },
        returns: { out_len: p.length },
        post: { dst: p.toString("hex") + "00".repeat(nodeStored.length - p.length) },
      };
    });
    const decSuite = parseJson(JSON.stringify({ schema: "zerolang-catalog-cases-v2", cases: decCases }));
    assert.equal(decSuite.ok, true);
    if (decSuite.ok) {
      const rep = runPublicCases("compress/deflate_stored_decode", decB.bytes, decSuite.value, "linux-x86_64", decC.value);
      if (rep.host === "") {
        assert.equal(rep.failed, 0, JSON.stringify(rep.cases));
        assert.equal(rep.executed, payloads.length);
      }
    }
  }
});

test("Phase 3 W2: all 6 catalog/compress bundles prove under Z3 and dropping disjoint_pairs refutes deflate_stored_decode", { skip: !HAS_Z3 }, () => {
  for (const b of P3_W2_COMPRESS_BUNDLES) {
    const pr = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      join(b.dir, b.hex),
      "--contract",
      join(b.dir, "contract.json"),
      "--spec",
      join(b.dir, "spec.json"),
      "--hints",
      join(b.dir, "proof/x86_64/proof.json"),
      "--solver",
      "z3",
      "--json",
    ]);
    assert.equal(pr.status, 0, `${b.id} prove: ${pr.stdout}${pr.stderr}`);
    const rep = JSON.parse(pr.stdout) as { ok: boolean; verdict: string };
    assert.equal(rep.ok, true, `${b.id} not ok`);
    assert.equal(rep.verdict, "PROVED", `${b.id} verdict=${rep.verdict}`);
  }

  // Negative proof test: omitting memory.disjoint_pairs allows dst/src aliasing, so Z3 must REFUTE the copy proof.
  const tmp = mkdtempSync(join(tmpdir(), "zl-p3-w2-disjoint-neg-"));
  try {
    const cPath = join(tmp, "contract-no-disjoint.json");
    const orig = JSON.parse(readFileSync(join(ROOT, "catalog/compress/x86_64/deflate_stored_decode@0.0.0/contract.json"), "utf8")) as {
      memory: { disjoint_pairs: string[][] };
    };
    orig.memory.disjoint_pairs = [];
    writeFileSync(cPath, JSON.stringify(orig, null, 2) + "\n", "utf8");
    const neg = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      "catalog/compress/x86_64/deflate_stored_decode@0.0.0/src/x86_64/deflate_stored_decode.hex",
      "--contract",
      cPath,
      "--spec",
      "catalog/compress/x86_64/deflate_stored_decode@0.0.0/spec.json",
      "--hints",
      "catalog/compress/x86_64/deflate_stored_decode@0.0.0/proof/x86_64/proof.json",
      "--solver",
      "z3",
      "--json",
    ]);
    assert.notEqual(neg.status, 0);
    const negRep = JSON.parse(neg.stdout) as { ok: boolean; verdict: string };
    assert.equal(negRep.ok, false);
    assert.notEqual(negRep.verdict, "PROVED");
    assert.ok(negRep.verdict === "REFUTED" || negRep.verdict === "UNKNOWN", `unexpected verdict: ${negRep.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 3 W2: catalog search resolves Rosetta aliases for zlib, gzip, deflate, inflate, and lz77", () => {
  for (const [q, expected] of [
    ["zlib", "compress/zlib_hdr_valid@0.0.0"],
    ["gzip", "compress/gzip_hdr_len@0.0.0"],
    ["deflate", "compress/deflate_stored_encode@0.0.0"],
    ["inflate", "compress/deflate_stored_decode@0.0.0"],
    ["lz77", "compress/lz77_match_len@0.0.0"],
  ] as const) {
    const sRes = runCli(["catalog", "search", "--q", q, "--target", "linux-x86_64", "--compact"]);
    assert.equal(sRes.status, 0, `${q}: ${sRes.stdout}${sRes.stderr}`);
    const sRep = JSON.parse(sRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(sRep.ok, true);
    assert.equal(sRep.matches[0]?.id, expected, `${q} top match`);
  }
});
