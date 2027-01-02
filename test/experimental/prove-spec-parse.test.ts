/**
 * Focused Section 4 tests for bijective compact expression syntax (`spec-fmt --compact` / `spec-parse`):
 *  1. 1-for-1 round-trip across every `SpecExpr` variant (`formatCompactExpr` <-> `parseCompactExpr`).
 *  2. Corpus-wide 1-for-1 bijection over every `catalog/` and `0grep` spec in the repository
 *     (`parseAndValidateSpec(orig)` deeply equals `parseAndValidateSpec(parseCompactSpecJson(formatCompactSpecJson(orig)))`).
 *  3. Fail-closed negative controls: missing sort suffix, depth overflow, size overflow, trailing tokens,
 *     unresolved identifiers, and unknown function calls.
 *  4. Live CLI round-trip (`spec-fmt --compact` -> `spec-parse` -> `spec-check`) supporting `ZERO_BIN`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";

import { parseJson } from "../../src/catalog/json.ts";
import { validateContract } from "../../src/catalog/schema.ts";
import {
  formatCompactExpr,
  formatCompactSpecJson,
  MAX_COMPACT_DEPTH,
  MAX_COMPACT_EXPR_CHARS,
  parseAndValidateSpec,
  parseCompactExpr,
  parseCompactSpecJson,
  specExprToCanonicalJson,
  u65FromSafeInt,
  u65Zero,
  type SpecExpr,
} from "../../src/experimental/prove/index.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");

function runZeroCli(args: readonly string[], timeoutMs = 30_000) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
}

function collectSpecFiles(dir: string, out: string[]): void {
  const entries = readdirSync(dir, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      collectSpecFiles(full, out);
    } else if (e.isFile() && (e.name === "spec.json" || e.name.endsWith(".spec.json"))) {
      out.push(full);
    }
  }
}

test("formatCompactExpr <-> parseCompactExpr is strictly bijective across every SpecExpr variant", () => {
  const u8Lit: SpecExpr = { op: "lit", sort: "u8", raw: "0x0a", value: u65FromSafeInt(10), boolValue: false };
  const u32Lit: SpecExpr = { op: "lit", sort: "u32", raw: "42", value: u65FromSafeInt(42), boolValue: false };
  const u64Lit: SpecExpr = { op: "lit", sort: "u64", raw: "0", value: u65Zero(), boolValue: false };
  const u65Lit: SpecExpr = { op: "lit", sort: "u65", raw: "18446744073709551616", value: { hi: 0, lo: 0, bit64: 1 }, boolValue: false };
  const trueLit: SpecExpr = { op: "lit", sort: "bool", raw: "true", value: u65Zero(), boolValue: true };
  const falseLit: SpecExpr = { op: "lit", sort: "bool", raw: "false", value: u65Zero(), boolValue: false };

  const samples: SpecExpr[] = [
    { op: "param", name: "len" },
    { op: "result", name: "count" },
    { op: "var", name: "i" },
    { op: "let", name: "end" },
    { op: "acc" },
    { op: "elem" },
    { op: "elem2" },
    u8Lit,
    u32Lit,
    u64Lit,
    u65Lit,
    trueLit,
    falseLit,
    { op: "bin", binOp: "add", a: { op: "param", name: "a" }, b: u64Lit },
    { op: "bin", binOp: "ashr", a: { op: "param", name: "x" }, b: u32Lit },
    { op: "bitnot", x: u8Lit },
    { op: "zext", target: "u64", x: u8Lit },
    { op: "trunc", target: "u8", x: { op: "param", name: "x" } },
    { op: "cmp", cmpOp: "ule", a: { op: "param", name: "x" }, b: u64Lit },
    { op: "and", args: [trueLit] },
    { op: "or", args: [falseLit] },
    { op: "and", args: [trueLit, falseLit, { op: "cmp", cmpOp: "eq", a: u8Lit, b: u8Lit }] },
    { op: "or", args: [falseLit, { op: "not", x: trueLit }] },
    { op: "ite", cond: trueLit, thenExpr: u64Lit, elseExpr: { op: "param", name: "n" } },
    { op: "load", width: 1, mem: "pre", ptr: "p", off: u64Lit },
    { op: "load", width: 8, mem: "post", ptr: "dst", off: { op: "var", name: "i" } },
    {
      op: "quant",
      quant: "forall",
      varName: "k",
      lo: u64Lit,
      hi: { op: "param", name: "len" },
      body: {
        op: "cmp",
        cmpOp: "ne",
        a: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "var", name: "k" } },
        b: u8Lit,
      },
    },
    { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } },
    { op: "idx" },
    { op: "lit", sort: "u16", raw: "1024", value: u65FromSafeInt(1024), boolValue: false },
    { op: "lit", sort: "u128", raw: "0x0102030405060708090a0b0c0d0e0f10", value: { lo: 0x0d0e0f10, hi: 0x090a0b0c, bit64: 0 }, boolValue: false, hex128: "0102030405060708090a0b0c0d0e0f10" },
    { op: "bin", binOp: "sdiv", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
    { op: "bin", binOp: "srem", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
    { op: "cmp", cmpOp: "slt", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
    { op: "cmp", cmpOp: "sle", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
    { op: "cmp", cmpOp: "sgt", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
    { op: "cmp", cmpOp: "sge", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
    { op: "load", width: 2, sort: "u16", mem: "pre", ptr: "p", off: u64Lit },
    { op: "load", width: 4, sort: "u32", mem: "post", ptr: "dst", off: u64Lit },
    { op: "load", width: 4, sort: "f32", mem: "pre", ptr: "p", off: u64Lit },
    { op: "load", width: 8, sort: "f64", mem: "post", ptr: "dst", off: u64Lit },
    { op: "mem_unchanged_all" },
    { op: "frame_outside", ptr: "dst", off: u64Lit, len: { op: "param", name: "n" } },
    {
      op: "frame_outside_many",
      regions: [
        { ptr: "dst1", off: u64Lit, len: { op: "param", name: "n1" } },
        { ptr: "dst2", off: u64Lit, len: { op: "param", name: "n2" } },
      ],
    },
    { op: "vec2d_lane", x: { op: "param", name: "v" }, lane: 1 },
    { op: "reg", name: "ax", sort: "u16" },
    { op: "reg", name: "rax", sort: "u64" },
    { op: "entry_reg", name: "rdi", sort: "u64" },
    { op: "flag", name: "cf" },
    { op: "vec_broadcast_eq", reg: "xmm0", value: u8Lit },
    { op: "vec_eq", reg: "xmm1", hex: "0a".repeat(16) },
    { op: "vec_lane", reg: "xmm2", laneBits: 8, index: 3, sort: "u8" },
    { op: "vec_lane_sum", reg: "xmm3", laneBits: 64 },
  ];

  for (let i = 0; i < samples.length; i++) {
    const expr = samples[i]!;
    const compact = formatCompactExpr(expr);
    const reparsed = parseCompactExpr(compact);
    assert.equal(reparsed.ok, true, `sample[${String(i)}] '${compact}' failed: ${reparsed.ok ? "" : reparsed.message}`);
    if (reparsed.ok) {
      assert.deepEqual(reparsed.expr, expr, `sample[${String(i)}] AST mismatch for '${compact}'`);
      assert.equal(specExprToCanonicalJson(reparsed.expr), specExprToCanonicalJson(expr));
    }
  }

  // Regression (PRRT_kwDOSejWrM7I2Y10): vec_lane JSON must not emit extra `sort` key rejected by schema.ts
  const vecLaneParsed = parseCompactExpr("vec_lane(xmm2, 8, 3)");
  assert.equal(vecLaneParsed.ok, true);
  if (vecLaneParsed.ok) {
    const jObj = JSON.parse(specExprToCanonicalJson(vecLaneParsed.expr)) as Record<string, unknown>;
    assert.deepEqual(Object.keys(jObj).sort(), ["index", "lane_bits", "op", "reg"]);
  }

  // Regression (PRRT_kwDOSejWrM7I2Y1r): valid spec whose expression exceeds compact parser depth/size
  // limits falls back to its original JSON AST node so spec-parse always accepts the output.
  let wideAnd: Record<string, unknown> = { op: "eq", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } };
  const many: Record<string, unknown>[] = [];
  for (let i = 0; i < 650; i++) many.push(wideAnd);
  wideAnd = { op: "and", args: many };
  const bigSpecRaw = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [wideAnd],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
  });
  const bigOrig = parseAndValidateSpec(bigSpecRaw, null);
  assert.equal(bigOrig.ok, true);
  if (bigOrig.ok) {
    const bigCompact = formatCompactSpecJson(bigSpecRaw, bigOrig.spec);
    assert.equal(bigCompact.ok, true);
    if (bigCompact.ok) {
      const bigReparsed = parseCompactSpecJson(bigCompact.json);
      assert.equal(bigReparsed.ok, true, bigReparsed.ok ? "" : bigReparsed.message);
      if (bigReparsed.ok) {
        const bigValid = parseAndValidateSpec(bigReparsed.json, null);
        assert.equal(bigValid.ok, true);
        if (bigValid.ok) assert.deepEqual(bigValid.spec, bigOrig.spec);
      }
    }
  }
});

test("corpus bijection: every real catalog/ and 0grep spec round-trips 1-for-1 with identical AST and smaller compact size", () => {
  const specFiles: string[] = [];
  collectSpecFiles(join(ROOT, "catalog"), specFiles);
  collectSpecFiles(FIXTURES, specFiles);
  assert.ok(specFiles.length >= 20, `expected >= 20 repository specs, found ${String(specFiles.length)}`);

  let checkedCount = 0;
  let totalOrigBytes = 0;
  let totalCompactBytes = 0;

  for (const specPath of specFiles) {
    const raw = readFileSync(specPath, "utf8");
    const maybeContract = join(dirname(specPath), "contract.json");
    const contractText = existsSync(maybeContract) ? readFileSync(maybeContract, "utf8") : null;
    const orig = parseAndValidateSpec(raw, contractText);
    if (!orig.ok) continue;

    const contractParamNames: string[] = [];
    if (contractText !== null) {
      const cj = parseJson(contractText);
      if (cj.ok) {
        const cv = validateContract(cj.value);
        if (cv.ok) {
          for (const p of cv.value.abi.params) contractParamNames.push(p.name);
        }
      }
    }

    const compact = formatCompactSpecJson(raw, orig.spec);
    assert.equal(compact.ok, true, `${specPath} compact format failed`);
    if (!compact.ok) continue;

    const expanded = parseCompactSpecJson(compact.json, contractParamNames);
    assert.equal(expanded.ok, true, `${specPath} compact parse failed: ${expanded.ok ? "" : expanded.message}`);
    if (!expanded.ok) continue;

    const roundtripped = parseAndValidateSpec(expanded.json, contractText);
    assert.equal(roundtripped.ok, true, `${specPath} expanded spec failed validation: ${roundtripped.ok ? "" : roundtripped.message}`);
    if (!roundtripped.ok) continue;

    assert.deepEqual(roundtripped.spec, orig.spec, `${specPath}: round-tripped RoutineSpec AST drifted`);
    const origHash = createHash("sha256").update(JSON.stringify(orig.spec)).digest("hex");
    const rtHash = createHash("sha256").update(JSON.stringify(roundtripped.spec)).digest("hex");
    assert.equal(rtHash, origHash, `${specPath}: canonical AST digest drifted`);

    totalOrigBytes += raw.length;
    totalCompactBytes += compact.json.length;
    checkedCount += 1;
  }

  assert.ok(checkedCount >= 20, `expected >= 20 validated specs round-tripped, got ${String(checkedCount)}`);
  assert.ok(
    totalCompactBytes < totalOrigBytes,
    `expected compact specs to be smaller than JSON AST specs (${String(totalCompactBytes)} vs ${String(totalOrigBytes)})`,
  );
});

test("parseCompactExpr fails closed on missing literal sorts, depth overflow, size overflow, and invalid syntax", () => {
  const rNoSort = parseCompactExpr("42");
  assert.equal(rNoSort.ok, false);
  if (!rNoSort.ok) assert.equal(rNoSort.code, "spec-parse-literal");

  const deep = "(".repeat(MAX_COMPACT_DEPTH + 16) + "true" + ")".repeat(MAX_COMPACT_DEPTH + 16);
  const t0 = Date.now();
  const rDeep = parseCompactExpr(deep);
  assert.equal(rDeep.ok, false);
  if (!rDeep.ok) assert.equal(rDeep.code, "spec-parse-depth");
  assert.ok(Date.now() - t0 < 200);

  const huge = "true && ".repeat(Math.ceil(MAX_COMPACT_EXPR_CHARS / 8) + 10) + "true";
  const rHuge = parseCompactExpr(huge);
  assert.equal(rHuge.ok, false);
  if (!rHuge.ok) assert.equal(rHuge.code, "spec-parse-too-large");

  const rTrail = parseCompactExpr("true false");
  assert.equal(rTrail.ok, false);
  if (!rTrail.ok) assert.equal(rTrail.code, "spec-parse-trailing");

  const rUnkIdent = parseCompactExpr("undeclared_var");
  assert.equal(rUnkIdent.ok, false);
  if (!rUnkIdent.ok) assert.equal(rUnkIdent.code, "spec-parse-unknown-ident");

  const rUnkCall = parseCompactExpr("mystery(0_u64)");
  assert.equal(rUnkCall.ok, false);
  if (!rUnkCall.ok) assert.equal(rUnkCall.code, "spec-parse-unknown-call");
});

test("live CLI spec-fmt --compact -> spec-parse -> spec-check round-trip and --expr parsing", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-spec-parse-cli-"));
  try {
    const srcSpec = join(FIXTURES, "0grep-count_lf_scalar.spec.json");

    // 1. spec-fmt --compact produces compact JSON with infix strings
    const rFmt = runZeroCli(["--experimental=prove", "spec-fmt", "--spec", srcSpec, "--compact"]);
    assert.equal(rFmt.status, 0, rFmt.stdout + rFmt.stderr);
    const compactPath = join(tmpDir, "count_lf.compact.spec.json");
    writeFileSync(compactPath, rFmt.stdout, "utf8");
    assert.ok(rFmt.stdout.includes("result.count"), "compact spec should contain compact infix expressions");

    // 2. spec-parse expands compact JSON back to canonical zerolang-spec-v1 JSON
    const rParse = runZeroCli(["--experimental=prove", "spec-parse", "--spec", compactPath]);
    assert.equal(rParse.status, 0, rParse.stdout + rParse.stderr);
    const expandedPath = join(tmpDir, "count_lf.expanded.spec.json");
    writeFileSync(expandedPath, rParse.stdout, "utf8");

    // 3. spec-check passes on expanded JSON with identical counts
    const rChkOrig = runZeroCli(["--experimental=prove", "spec-check", "--spec", srcSpec]);
    const rChkExp = runZeroCli(["--experimental=prove", "spec-check", "--spec", expandedPath]);
    assert.equal(rChkOrig.status, 0, rChkOrig.stderr);
    assert.equal(rChkExp.status, 0, rChkExp.stderr);
    assert.deepEqual(JSON.parse(rChkExp.stdout), JSON.parse(rChkOrig.stdout));

    // 4. Single expression --expr mode
    const rExpr = runZeroCli(["--experimental=prove", "spec-parse", "--expr", "(result.count == fold.lf_count(param.len))"]);
    assert.equal(rExpr.status, 0, rExpr.stdout + rExpr.stderr);
    const jExpr = JSON.parse(rExpr.stdout) as { op: string; a: { op: string; name: string }; b: { op: string; name: string } };
    assert.equal(jExpr.op, "eq");
    assert.equal(jExpr.a.op, "result");
    assert.equal(jExpr.b.op, "fold_at");

    // 5. Usage and refusal controls
    assert.equal(runZeroCli(["--experimental=prove", "spec-parse"]).status, 2);
    assert.equal(runZeroCli(["--experimental=prove", "spec-parse", "--expr", "123"]).status, 1);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
