/**
 * Tests for the frozen `zerolang-proof-receipt-v2` JSON Schema, `validateProveReportV2`,
 * and unweakened counterexample extraction (`src/experimental/prove/counterexample.ts`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildCounterexampleQuery,
  isSoundStrengtheningOf,
  normalizeSmtLiteral,
  parseGetValueOutput,
  parseSmtScript,
  resolveSolver,
  runSmt2,
  sha256Smt,
  solveVcBatchWithEvidenceAsync,
  validateProveReportV2,
  type ProofCounterexample,
  type SolvedQueryRecord,
  type VcSolveInput,
} from "../../src/experimental/prove/index.ts";
import { ROOT, runCli } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const SCHEMA_PATH = join(ROOT, "docs/schemas/zerolang-prove-report-v2.schema.json");

type JsonSchemaNode = {
  $ref?: string;
  $defs?: Record<string, JsonSchemaNode>;
  oneOf?: JsonSchemaNode[];
  type?: string;
  const?: unknown;
  enum?: unknown[];
  pattern?: string;
  minLength?: number;
  minimum?: number;
  maxItems?: number;
  required?: string[];
  additionalProperties?: boolean;
  properties?: Record<string, JsonSchemaNode>;
  items?: JsonSchemaNode;
};

function validateAgainstSchema(
  rootSchema: JsonSchemaNode,
  node: JsonSchemaNode,
  value: unknown,
  path: string,
): string | null {
  if (node.$ref !== undefined) {
    const prefix = "#/$defs/";
    if (!node.$ref.startsWith(prefix)) return `${path}: unsupported $ref ${node.$ref}`;
    const defName = node.$ref.slice(prefix.length);
    const target = rootSchema.$defs?.[defName];
    if (target === undefined) return `${path}: missing $def ${defName}`;
    return validateAgainstSchema(rootSchema, target, value, path);
  }
  if (node.oneOf !== undefined) {
    let matches = 0;
    const errs: string[] = [];
    for (let i = 0; i < node.oneOf.length; i++) {
      const err = validateAgainstSchema(rootSchema, node.oneOf[i] as JsonSchemaNode, value, path);
      if (err === null) matches += 1;
      else errs.push(`branch[${String(i)}]: ${err}`);
    }
    if (matches === 1) return null;
    if (matches > 1) return `${path}: matched ${String(matches)} oneOf branches (expected 1)`;
    return `${path}: matched 0 oneOf branches (${errs.slice(0, 3).join(" ; ")})`;
  }
  if (node.const !== undefined) {
    if (value !== node.const) return `${path}: expected const ${JSON.stringify(node.const)}, got ${JSON.stringify(value)}`;
    return null;
  }
  if (node.enum !== undefined) {
    if (!node.enum.includes(value)) return `${path}: value ${JSON.stringify(value)} not in enum`;
  }
  if (node.type !== undefined) {
    if (node.type === "null") {
      if (value !== null) return `${path}: expected null`;
      return null;
    }
    if (node.type === "boolean") {
      if (typeof value !== "boolean") return `${path}: expected boolean`;
      return null;
    }
    if (node.type === "integer") {
      if (typeof value !== "number" || !Number.isInteger(value)) return `${path}: expected integer`;
      if (node.minimum !== undefined && value < node.minimum) return `${path}: ${String(value)} < ${String(node.minimum)}`;
      return null;
    }
    if (node.type === "string") {
      if (typeof value !== "string") return `${path}: expected string`;
      if (node.minLength !== undefined && value.length < node.minLength) return `${path}: string too short`;
      if (node.pattern !== undefined && !new RegExp(node.pattern).test(value)) {
        return `${path}: string '${value}' failed pattern ${node.pattern}`;
      }
      return null;
    }
    if (node.type === "array") {
      if (!Array.isArray(value)) return `${path}: expected array`;
      if (node.maxItems !== undefined && value.length > node.maxItems) return `${path}: array exceeds maxItems`;
      if (node.items !== undefined) {
        for (let i = 0; i < value.length; i++) {
          const err = validateAgainstSchema(rootSchema, node.items, value[i], `${path}[${String(i)}]`);
          if (err !== null) return err;
        }
      }
      return null;
    }
    if (node.type === "object") {
      if (value === null || typeof value !== "object" || Array.isArray(value)) return `${path}: expected object`;
      const obj = value as Record<string, unknown>;
      if (node.required !== undefined) {
        for (const req of node.required) {
          if (!(req in obj)) return `${path}: missing required key '${req}'`;
        }
      }
      const props = node.properties ?? {};
      for (const k of Object.keys(obj)) {
        const sub = props[k];
        if (sub === undefined) {
          if (node.additionalProperties === false) return `${path}: unexpected additional property '${k}'`;
          continue;
        }
        const err = validateAgainstSchema(rootSchema, sub, obj[k], `${path}.${k}`);
        if (err !== null) return err;
      }
      return null;
    }
  }
  return null;
}

test("isSoundStrengtheningOf accepts added assertions and rejects weakenings", () => {
  const orig = [
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(assert (bvuge x #x0000000000000064))",
    "(assert (bvule x #x0000000000000069))",
    "(check-sat)",
  ].join("\n");

  const strengthened = [
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(assert (bvuge x #x0000000000000064))",
    "(assert (bvule x #x0000000000000069))",
    "(assert (bvule x #x0000000000000065))",
    "(check-sat)",
  ].join("\n");

  const weakened = [
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(assert (bvule x #x0000000000000069))",
    "(check-sat)",
  ].join("\n");

  assert.equal(isSoundStrengtheningOf(orig, orig), true);
  assert.equal(isSoundStrengtheningOf(orig, strengthened), true);
  assert.equal(isSoundStrengtheningOf(orig, weakened), false);
});

test("buildCounterexampleQuery, normalizeSmtLiteral, and parseGetValueOutput handle Z3 and Bitwuzla formats", () => {
  const smt = [
    "(set-logic QF_AUFBV)",
    "(set-option :produce-models false)",
    "(declare-const mem0 (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const s0_rsi (_ BitVec 64))",
    "(declare-const s0_rdi (_ BitVec 64))",
    "(declare-const flag_zf Bool)",
    "(assert (= s0_rdi #x0000000000000041))",
    "(check-sat)",
  ].join("\n");

  const plan = buildCounterexampleQuery(smt, 2);
  assert.ok(plan !== null);
  assert.equal(plan.truncated, true);
  assert.ok(plan.smt2.includes("(set-option :produce-models true)"));
  assert.ok(!plan.smt2.includes("(set-option :produce-models false)"));
  // Sorted scalar symbols capped to 2: flag_zf, s0_rdi (mem0 is Array and skipped)
  assert.deepEqual(Array.from(plan.symbolSorts.keys()), ["flag_zf", "s0_rdi"]);

  const fullPlan = buildCounterexampleQuery(smt);
  assert.ok(fullPlan !== null);
  assert.equal(fullPlan.truncated, false);

  // Bitwuzla #b... normalizes to lowercase #x... matching Z3
  const parsedBw = parseGetValueOutput(
    "sat\n((s0_rdi #b0000000000000000000000000000000000000000000000000000000001000001)\n (s0_rsi #x000000000000000A)\n (flag_zf true))\n",
    fullPlan.symbolSorts,
  );
  assert.deepEqual(parsedBw, [
    { name: "flag_zf", sort: "Bool", value: "true" },
    { name: "s0_rdi", sort: "(_ BitVec 64)", value: "#x0000000000000041" },
    { name: "s0_rsi", sort: "(_ BitVec 64)", value: "#x000000000000000a" },
  ]);

  // Non-sat or undeclared symbol fails closed
  assert.equal(parseGetValueOutput("unsat\n", fullPlan.symbolSorts), null);
  assert.equal(parseGetValueOutput("sat\n((unknown_sym true))\n", fullPlan.symbolSorts), null);

  const negExpr = parseSmtScript("(- 42)");
  assert.equal(negExpr.ok, true);
  if (negExpr.ok) assert.equal(normalizeSmtLiteral(negExpr.forms[0]!), "-42");
});

test("counterexamples come strictly from the unweakened condition, never from weakened qfSmt2", async () => {
  const z3 = resolveSolver("z3");
  if (process.env["ZERO_REQUIRE_Z3"] === "1") {
    assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
  }
  if (!z3.ok) return;

  // Case A: Weakened qfSmt2 is SAT (drops hypothesis x = 1), but unweakened smt2 is UNSAT -> PROVED, no counterexample.
  {
    const origUnsat = [
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(assert (= x #x0000000000000001))",
      "(assert (not (= x #x0000000000000001)))",
      "(check-sat)",
    ].join("\n") + "\n";
    const weakSat = [
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(assert (not (= x #x0000000000000001)))",
      "(check-sat)",
    ].join("\n") + "\n";
    const vc: VcSolveInput = {
      name: "vc_spurious_weak_sat",
      kind: "proof",
      smt2: origUnsat,
      qfSmt2: weakSat,
      sha256: sha256Smt(origUnsat),
    };
    const sink: SolvedQueryRecord[] = [];
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      vcs: [vc],
      timeoutMs: 5000,
      disableLiaFastpath: true,
      evidenceSink: sink,
    });
    assert.equal(out.ok, true);
    assert.equal(out.verdict, "PROVED");
    assert.equal(out.counterexample, null);
  }

  // Case B: Weakened qfSmt2 drops `x >= 0x64` (allowing x = 0), while unweakened smt2 requires `0x64 <= x <= 0x69` (still SAT).
  // Counterexample MUST satisfy the unweakened smt2 (`0x64 <= x <= 0x69`), with source="original" and query_sha256=sha256(orig).
  {
    const origSat = [
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(assert (bvuge x #x0000000000000064))",
      "(assert (bvule x #x0000000000000069))",
      "(check-sat)",
    ].join("\n") + "\n";
    const weakSat = [
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(assert (bvule x #x0000000000000069))",
      "(check-sat)",
    ].join("\n") + "\n";
    // Also supply a tampered refuteSmt2 that weakens (drops bvuge): must be rejected by isSoundStrengtheningOf!
    const vc: VcSolveInput = {
      name: "vc_unweakened_model",
      kind: "proof",
      smt2: origSat,
      qfSmt2: weakSat,
      refuteSmt2: weakSat,
      sha256: sha256Smt(origSat),
    };
    const sink: SolvedQueryRecord[] = [];
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      vcs: [vc],
      timeoutMs: 5000,
      disableLiaFastpath: true,
      evidenceSink: sink,
    });
    assert.equal(out.ok, false);
    assert.equal(out.verdict, "REFUTED");
    assert.ok(out.counterexample !== null && out.counterexample !== undefined);
    const ce = out.counterexample as ProofCounterexample;
    assert.equal(ce.vc_name, "vc_unweakened_model");
    assert.equal(ce.unweakened, true);
    assert.equal(ce.source, "original");
    assert.equal(ce.query_sha256, sha256Smt(origSat));
    const xAssign = ce.assignments.find((a) => a.name === "x");
    assert.ok(xAssign !== undefined, "expected x assignment");
    const xNum = Number.parseInt(xAssign.value.slice(2), 16);
    assert.ok(xNum >= 0x64 && xNum <= 0x69, `expected unweakened model 0x64..0x69, got ${xAssign.value}`);
  }
});

test("frozen JSON Schema and validateProveReportV2 accept all live CLI report variants and reject weakened counterexamples", () => {
  const schema = JSON.parse(readFileSync(SCHEMA_PATH, "utf8")) as JsonSchemaNode;
  const wordHex = join(FIXTURES, "0grep-is_ascii_word_byte.hex");
  const wordSpec = join(FIXTURES, "0grep-is_ascii_word_byte.spec.json");
  const wordHints = join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json");
  const ctHex = join(FIXTURES, "ct_memeq.hex");
  const ctSpec = join(FIXTURES, "ct_memeq.spec.json");
  const ctHints = join(FIXTURES, "ct_memeq.x86_64.proof.json");
  const ctContract = join(FIXTURES, "ct_memeq.contract.json");

  const assertConforms = (label: string, rawStdout: string): Record<string, unknown> => {
    const obj = JSON.parse(rawStdout) as Record<string, unknown>;
    const err = validateAgainstSchema(schema, schema, obj, label);
    assert.equal(err, null, `${label} failed JSON schema: ${String(err)}\n${rawStdout}`);
    if (obj["schema"] === "zerolang-proof-receipt-v2") {
      const v2 = validateProveReportV2(rawStdout);
      assert.equal(v2.ok, true, `${label} failed validateProveReportV2: ${v2.ok ? "" : v2.message}`);
    }
    return obj;
  };

  // 1. UNPROVED (--solver none: emits VCs, explicitly unproved with nonzero exit)
  const emitted = runCli([
    "--experimental=prove", "prove",
    "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints,
    "--solver", "none",
  ]);
  assert.equal(emitted.status, 1);
  const emittedObj = assertConforms("UNPROVED", emitted.stdout);
  assert.equal(emittedObj["ok"], false);
  assert.equal(emittedObj["verdict"], "UNPROVED");
  assert.equal(emittedObj["code"], "prove-no-solver");
  assert.equal(emittedObj["counterexample"], null);

  // 2. SIDE_CHANNEL_PROVED (side-channel-only without Tier-2 SMT)
  const scOnly = runCli([
    "--experimental=prove", "prove",
    "--hex", ctHex, "--spec", ctSpec, "--hints", ctHints, "--contract", ctContract,
    "--mode", "side-channel",
  ]);
  assert.equal(scOnly.status, 0);
  assertConforms("SIDE_CHANNEL_PROVED", scOnly.stdout);

  const tmpDir = mkdtempSync(join(tmpdir(), "zero-report-schema-"));
  try {
    // 3. VERIFY_FAILED (invalid instruction byte 0xff 0xff)
    const badHex = join(tmpDir, "bad.hex");
    writeFileSync(badHex, "ff ff\n");
    const vFail = runCli([
      "--experimental=prove", "prove",
      "--hex", badHex, "--spec", wordSpec, "--hints", wordHints,
      "--solver", "none",
    ]);
    assert.equal(vFail.status, 1);
    assertConforms("VERIFY_FAILED", vFail.stdout);

    // 4. ERROR (--mode side-channel without secrets)
    const noSec = runCli([
      "--experimental=prove", "prove",
      "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints,
      "--mode", "side-channel",
    ]);
    assert.equal(noSec.status, 1);
    assertConforms("ERROR_NO_SECRETS", noSec.stdout);

    // 5. --clear-cache
    const clearCache = runCli([
      "--experimental=prove", "prove",
      "--clear-cache", "--cache-dir", join(tmpDir, "cache"),
    ]);
    assert.equal(clearCache.status, 0);
    assertConforms("CLEAR_CACHE", clearCache.stdout);

    // 6. Live Z3 + Bitwuzla: PROVED, REFUTED (with unweakened counterexample verified against emitted SMT2), VACUOUS
    const z3 = resolveSolver("z3");
    if (process.env["ZERO_REQUIRE_Z3"] === "1") {
      assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
    }
    if (z3.ok) {
      const proved = runCli([
        "--experimental=prove", "prove",
        "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints,
        "--solver", "z3", "--no-cache",
      ]);
      assert.equal(proved.status, 0, proved.stdout + proved.stderr);
      const provedObj = assertConforms("PROVED", proved.stdout);
      assert.equal(provedObj["counterexample"], null);

      // Mutated routine -> REFUTED with unweakened counterexample
      const mutHex = join(tmpDir, "mut.hex");
      // Always returns 0 (`xor eax, eax; ret`) -> violates is_ascii_word_byte spec
      writeFileSync(mutHex, "31 c0 c3\n");
      const emitDir = join(tmpDir, "smt");
      writeFileSync(join(tmpDir, "vac.spec.json"), JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "b", kind: "int", sort: "u8" }],
        returns: [{ name: "is_word", sort: "bool" }],
        requires: [
          { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u8", v: 1 } },
          { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u8", v: 2 } },
        ],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }));

      const vac = runCli([
        "--experimental=prove", "prove",
        "--hex", wordHex, "--spec", join(tmpDir, "vac.spec.json"), "--hints", wordHints,
        "--solver", "z3", "--no-cache",
      ]);
      assert.equal(vac.status, 1);
      const vacObj = assertConforms("VACUOUS", vac.stdout);
      assert.equal(vacObj["verdict"], "VACUOUS");
      assert.equal(vacObj["counterexample"], null);

      const smtOutDir = mkdtempSync(join(tmpdir(), "zero-ce-smt-"));
      try {
        const refuted = runCli([
          "--experimental=prove", "prove",
          "--hex", mutHex, "--spec", wordSpec, "--hints", wordHints,
          "--emit-smt2", smtOutDir,
          "--solver", "z3", "--no-cache",
        ]);
        assert.equal(refuted.status, 1);
        const refObj = assertConforms("REFUTED_Z3", refuted.stdout);
        assert.equal(refObj["verdict"], "REFUTED");
        const ce = refObj["counterexample"] as ProofCounterexample | null;
        assert.ok(ce !== null, "expected non-null counterexample on REFUTED");
        assert.equal(ce.unweakened, true);
        assert.equal(ce.source, "original");
        assert.equal(ce.solver, "z3");
        assert.ok(ce.assignments.length > 0);

        // Independently verify that asserting the counterexample assignments in the emitted
        // unweakened VC `.smt2` file is still SAT in Z3!
        const emittedVcText = readFileSync(join(smtOutDir, `${ce.vc_name}.smt2`), "utf8");
        assert.equal(ce.query_sha256, sha256Smt(emittedVcText));
        const checkLines = emittedVcText.trimEnd().split("\n");
        assert.equal(checkLines[checkLines.length - 1], "(check-sat)");
        const checkSatLine = checkLines.pop() as string;
        for (const a of ce.assignments) {
          checkLines.push(`(assert (= ${a.name} ${a.value}))`);
        }
        checkLines.push(checkSatLine);
        const verified = runSmt2("z3", checkLines.join("\n") + "\n", 5000);
        assert.equal(verified.status, "sat", `counterexample did not satisfy unweakened VC: ${verified.detail}`);

        // Negative schema checks on tampered receipts:
        // 1. Weakened source rejected
        const badSource = JSON.stringify({
          ...refObj,
          counterexample: { ...ce, source: "reduced_part" },
        });
        assert.notEqual(validateAgainstSchema(schema, schema, JSON.parse(badSource), "bad_source"), null);
        const badSrcV2 = validateProveReportV2(badSource);
        assert.equal(badSrcV2.ok, false);
        if (!badSrcV2.ok) assert.equal(badSrcV2.code, "receipt-weakened-counterexample");

        // 2. unweakened: false rejected
        const badUnw = JSON.stringify({
          ...refObj,
          counterexample: { ...ce, unweakened: false },
        });
        assert.notEqual(validateAgainstSchema(schema, schema, JSON.parse(badUnw), "bad_unw"), null);
        const badUnwV2 = validateProveReportV2(badUnw);
        assert.equal(badUnwV2.ok, false);
        if (!badUnwV2.ok) assert.equal(badUnwV2.code, "receipt-weakened-counterexample");

        // 3. Non-null counterexample on PROVED rejected
        const badProvedCe = JSON.stringify({
          ...provedObj,
          counterexample: ce,
        });
        const badProvedV2 = validateProveReportV2(badProvedCe);
        assert.equal(badProvedV2.ok, false);

        // 4. Unknown extra field rejected
        const badExtra = JSON.stringify({ ...provedObj, undocumented_field: 123 });
        assert.notEqual(validateAgainstSchema(schema, schema, JSON.parse(badExtra), "bad_extra"), null);
        assert.equal(validateProveReportV2(badExtra).ok, false);

        // 5. Missing any required frozen v2 field MUST fail closed in both JSON Schema and validateProveReportV2
        const requiredV2Keys = [
          "schema", "lowering", "ir_schema", "ok", "verdict", "target", "code", "proof_mode",
          "profile", "code_bytes", "insn_count", "code_sha256", "code_va", "rodata_va",
          "rodata_offset", "rodata_bytes", "rodata_sha256", "elf_segment_align",
          "contract_sha256", "spec_sha256", "hints_sha256", "vc_set_sha256",
          "solved_query_set_sha256", "solver", "solver_version", "solver_mode",
          "secondary_solver", "secondary_solver_version", "crosscheck", "counterexample",
          "vcs", "solved_queries", "side_channel",
        ];
        for (const reqKey of requiredV2Keys) {
          const copy: Record<string, unknown> = { ...provedObj };
          delete copy[reqKey];
          const raw = JSON.stringify(copy);
          assert.notEqual(
            validateAgainstSchema(schema, schema, copy, `missing_${reqKey}`),
            null,
            `JSON schema should reject receipt missing '${reqKey}'`,
          );
          assert.equal(
            validateProveReportV2(raw).ok,
            false,
            `validateProveReportV2 should reject receipt missing '${reqKey}'`,
          );
        }
      } finally {
        rmSync(smtOutDir, { recursive: true, force: true });
      }

      const bw = resolveSolver("bitwuzla");
      if (bw.ok) {
        const refBw = runCli([
          "--experimental=prove", "prove",
          "--hex", mutHex, "--spec", wordSpec, "--hints", wordHints,
          "--solver", "bitwuzla", "--no-cache",
        ]);
        assert.equal(refBw.status, 1);
        const refBwObj = assertConforms("REFUTED_BITWUZLA", refBw.stdout);
        const bwCe = refBwObj["counterexample"] as ProofCounterexample | null;
        assert.ok(bwCe !== null);
        assert.equal(bwCe.unweakened, true);
        assert.equal(bwCe.solver, "bitwuzla");
        assert.ok(bwCe.assignments.length > 0);
      }
      void emitDir;
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("JSON Schema and validateProveReportV2 accept full-mode v2 CT model receipts and reject unknown models", () => {
  const schema = JSON.parse(readFileSync(SCHEMA_PATH, "utf8")) as JsonSchemaNode;
  const cases: readonly { label: string; target: string; ctModel: string; hex: string; contract: string; hints: string }[] = [
    {
      label: "x86_64-doitm-v2",
      target: "linux-x86_64",
      ctModel: "x86_64-doitm-v2",
      hex: join(FIXTURES, "ct_memeq.hex"),
      contract: join(FIXTURES, "ct_memeq.contract.json"),
      hints: join(FIXTURES, "ct_memeq.x86_64.proof.json"),
    },
    {
      label: "aarch64-dit-v2",
      target: "linux-aarch64",
      ctModel: "aarch64-dit-v2",
      hex: join(FIXTURES, "ct_memeq-arm64.hex"),
      contract: join(FIXTURES, "ct_memeq-arm64.contract.json"),
      hints: join(FIXTURES, "ct_memeq-arm64.proof.json"),
    },
  ];
  for (const c of cases) {
    const r = runCli([
      "--experimental=prove",
      "prove",
      "--target", c.target,
      "--hex", c.hex,
      "--contract", c.contract,
      "--spec", join(FIXTURES, "ct_memeq.spec.json"),
      "--hints", c.hints,
      "--mode", "full",
      "--ct-model", c.ctModel,
      "--solver", "none",
      "--no-cache",
    ]);
    assert.equal(r.status, 1, `${c.label}: ${r.stdout}\n${r.stderr}`);
    const parsed = JSON.parse(r.stdout) as Record<string, unknown>;
    assert.equal(parsed["ok"], false);
    assert.equal(parsed["verdict"], "UNPROVED");
    assert.equal(parsed["code"], "prove-no-solver");
    assert.equal((parsed["side_channel"] as Record<string, unknown>)?.["model"], c.ctModel);
    const schemaErr = validateAgainstSchema(schema, schema, parsed, c.label);
    assert.equal(schemaErr, null, `${c.label} JSON Schema rejected valid v2 CT receipt: ${String(schemaErr)}`);
    const v2Res = validateProveReportV2(r.stdout);
    assert.equal(v2Res.ok, true, `${c.label} validateProveReportV2 rejected valid v2 CT receipt: ${v2Res.ok ? "" : v2Res.message}`);

    // Negative: unknown CT model fails both validators.
    const badObj = {
      ...parsed,
      side_channel: { ...(parsed["side_channel"] as Record<string, unknown>), model: "x86_64-doitm-v99" },
    };
    assert.notEqual(validateAgainstSchema(schema, schema, badObj, `${c.label}_bad`), null);
    assert.equal(validateProveReportV2(JSON.stringify(badObj)).ok, false);
  }
});
