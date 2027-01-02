/**
 * Tests for `--experimental=prove` (Step L1):
 *   - Closed-JSON `zerolang-spec-v1` parser and static sort checker
 *   - `contract.json` import (including syscall and `requires` refusals)
 *   - Deterministic read-only infix renderer (`spec-fmt`)
 *   - Bounded concrete evaluator (`spec-eval`) over real `0grep` kernel specs and
 *     catalog items, plus fail-closed negative fixtures and CLI opt-in isolation.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  MAX_CUTPOINTS,
  PROOF_RECEIPT_SCHEMA,
  checkVcReduction,
  computeCutpointSccs,
  emitX64ProofVcs,
  evaluateCasesJson,
  formatSpecInfix,
  parseAndValidateProofReceipt,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  runSmt2,
  type RoutineSpec,
} from "../../src/experimental/prove/index.ts";
import { u64FromLoHi } from "../../src/verify/ir-x64.ts";
import { runBatchOnRealCpu } from "../x64-cpu-oracle.ts";
import { ROOT, cli, readCatalogContract } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

function runZero(args: readonly string[], env: Record<string, string> = {}): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
    env: { ...process.env, ...env },
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

const ZERO_GREP_KERNELS: readonly { id: string; expectedCases: number }[] = [
  { id: "count_lf_scalar", expectedCases: 5 },
  { id: "find_lf_sse2", expectedCases: 5 },
  { id: "find_byte_avx512", expectedCases: 5 },
  { id: "has_nul_avx512", expectedCases: 5 },
  { id: "memeq_unaligned", expectedCases: 6 },
  { id: "memeq_ascii_icase", expectedCases: 5 },
  { id: "is_ascii_word_byte", expectedCases: 6 },
];

test("0grep intent.md fixture is hashed as raw prose and carries merged §3 + project sections", () => {
  const text = readFixture("0grep-intent.md");
  const digest = createHash("sha256").update(text, "utf8").digest("hex");
  assert.equal(digest.length, 64);
  assert.match(text, /## Purpose and audience/);
  assert.match(text, /## Behavior/);
  assert.match(text, /## Priorities and trade-offs/);
  assert.match(text, /## Non-goals/);
  assert.match(text, /## Resource budgets/);
  assert.match(text, /## Edge-case rulings/);
});

test("all 7 real 0grep hot-kernel specs parse, format, and pass all 37 known-answer cases", () => {
  let totalCases = 0;
  for (const kernel of ZERO_GREP_KERNELS) {
    const specText = readFixture(`0grep-${kernel.id}.spec.json`);
    const casesText = readFixture(`0grep-${kernel.id}.cases.json`);
    const parsed = parseAndValidateSpec(specText, null);
    assert.equal(parsed.ok, true, `${kernel.id}: ${parsed.ok ? "" : parsed.message}`);
    if (!parsed.ok) continue;

    const rendered = formatSpecInfix(parsed.spec);
    assert.match(rendered, /spec \(zerolang-spec-v1\)/);
    assert.match(rendered, /ensures\[0\]:/);

    const report = evaluateCasesJson(parsed.spec, casesText);
    assert.equal(report.ok, true, `${kernel.id}: ${JSON.stringify(report)}`);
    assert.equal(report.total, kernel.expectedCases);
    assert.equal(report.passed, kernel.expectedCases);
    assert.equal(report.failed, 0);
    totalCases += report.total;
  }
  assert.equal(totalCases, 37);
});

test("0grep memeq_unaligned spec rejects len == 0 via requires (audit finding A1)", () => {
  const parsed = parseAndValidateSpec(readFixture("0grep-memeq_unaligned.spec.json"), null);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const emptyCase = JSON.stringify({
    cases: [{ name: "empty_forbidden_a1", inputs: { a_hex: "", b_hex: "", len: 0 }, expected: { equal: true } }],
  });
  const report = evaluateCasesJson(parsed.spec, emptyCase);
  assert.equal(report.ok, false);
  assert.equal(report.cases[0]?.code, "requires-failed");
});

test("contract-imported core/memchr and core/fnv1a_64 specs validate and evaluate with exact 64-bit arithmetic", () => {
  const memchrContract = JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")));
  const memchrParsed = parseAndValidateSpec(readFixture("core-memchr.spec.json"), memchrContract);
  assert.equal(memchrParsed.ok, true, memchrParsed.ok ? "" : memchrParsed.message);
  if (memchrParsed.ok) {
    assert.equal(memchrParsed.spec.contractId, "core/memchr");
    assert.equal(memchrParsed.spec.redZoneBytes, 128);
    const rep = evaluateCasesJson(memchrParsed.spec, readFixture("core-memchr.cases.json"));
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.equal(rep.passed, 3);
  }

  const fnvContract = JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/fnv1a_64@0.0.0/x86_64")));
  const fnvParsed = parseAndValidateSpec(readFixture("core-fnv1a_64.spec.json"), fnvContract);
  assert.equal(fnvParsed.ok, true, fnvParsed.ok ? "" : fnvParsed.message);
  if (fnvParsed.ok) {
    const rep = evaluateCasesJson(fnvParsed.spec, readFixture("core-fnv1a_64.cases.json"));
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.equal(rep.passed, 2);
  }
});

test("negative schema fixtures fail closed: unknown key, duplicate key, reg op, sort mismatch, syscall, contract requires", () => {
  // Unknown key
  const r1 = parseAndValidateSpec(
    JSON.stringify({ schema: "zerolang-spec-v1", bogus: 1, params: [], returns: [], requires: [], ensures: [{ op: "lit", sort: "bool", v: true }] }),
    null,
  );
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "spec-invalid");

  // Duplicate key
  const r2 = parseAndValidateSpec('{"schema":"zerolang-spec-v1","schema":"zerolang-spec-v1","params":[],"returns":[],"requires":[],"ensures":[]}', null);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "spec-parse-error");

  // Register op forbidden in portable spec.json
  const r3 = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "reg", name: "rax" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }),
    null,
  );
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "spec-invalid");

  // Sort mismatch: u8 + u64
  const r4 = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u8" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } }, b: { op: "result", name: "r" } }],
    }),
    null,
  );
  assert.equal(r4.ok, false);
  if (!r4.ok) assert.equal(r4.code, "spec-type-error");

  // Syscall contract refused
  const sysContract = JSON.stringify(readCatalogContract(join(ROOT, "catalog/sys/read@0.0.0/x86_64")));
  const r5 = parseAndValidateSpec(JSON.stringify({ schema: "zerolang-spec-v1", requires: [], ensures: [{ op: "lit", sort: "bool", v: true }] }), sysContract);
  assert.equal(r5.ok, false);
  if (!r5.ok) assert.equal(r5.code, "spec-unsupported-syscall");

  // Non-empty requires with --contract is accepted (discharged at callee sites; CONDITIONAL_PROVED at top-level entrypoints)
  const memchrContract = JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")));
  const r6 = parseAndValidateSpec(
    JSON.stringify({ schema: "zerolang-spec-v1", requires: [{ op: "lit", sort: "bool", v: true }], ensures: [{ op: "lit", sort: "bool", v: true }] }),
    memchrContract,
  );
  assert.equal(r6.ok, true);
  if (r6.ok) assert.equal(r6.spec.requires.length, 1);
});

test("negative evaluator fixtures fail closed: out-of-span load, iteration cap, wrong output, frame_outside violation", () => {
  // Out-of-span load
  const oobSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read" }],
      returns: [{ name: "b", sort: "u8" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 4 } }, b: { op: "result", name: "b" } }],
    }),
    null,
  );
  assert.equal(oobSpec.ok, true);
  if (oobSpec.ok) {
    const rep = evaluateCasesJson(oobSpec.spec, JSON.stringify({ cases: [{ name: "oob", inputs: { p_hex: "0102" }, expected: { b: 0 } }] }));
    assert.equal(rep.ok, false);
    assert.equal(rep.cases[0]?.code, "out-of-span-load");
  }

  // Quantifier iteration cap exceeded
  const lfSpec = parseAndValidateSpec(readFixture("0grep-find_lf_sse2.spec.json"), null);
  assert.equal(lfSpec.ok, true);
  if (lfSpec.ok) {
    const rep = evaluateCasesJson(lfSpec.spec, readFixture("0grep-find_lf_sse2.cases.json"), 8);
    assert.equal(rep.ok, false);
    assert.equal(rep.cases.some((c) => c.code === "concrete-eval-bound"), true);
  }

  // Wrong expected output caught
  const wordSpec = parseAndValidateSpec(readFixture("0grep-is_ascii_word_byte.spec.json"), null);
  assert.equal(wordSpec.ok, true);
  if (wordSpec.ok) {
    const rep = evaluateCasesJson(wordSpec.spec, JSON.stringify({ cases: [{ name: "wrong", inputs: { b: 0x20 }, expected: { is_word: true } }] }));
    assert.equal(rep.ok, false);
    assert.equal(rep.cases[0]?.code, "ensures-failed");
  }

  // frame_outside detects write outside allowed [1, 2) slice
  const frameSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "frame_outside", ptr: "buf", off: { op: "lit", sort: "u64", v: 1 }, len: { op: "lit", sort: "u64", v: 1 } }],
    }),
    null,
  );
  assert.equal(frameSpec.ok, true);
  if (frameSpec.ok) {
    const okRep = evaluateCasesJson(
      frameSpec.spec,
      JSON.stringify({ cases: [{ name: "in_slice", inputs: { buf_hex: "aabbcc" }, expected: { r: 0, buf_post_hex: "aa99cc" } }] }),
    );
    assert.equal(okRep.ok, true);
    const badRep = evaluateCasesJson(
      frameSpec.spec,
      JSON.stringify({ cases: [{ name: "outside_slice", inputs: { buf_hex: "aabbcc" }, expected: { r: 0, buf_post_hex: "0099cc" } }] }),
    );
    assert.equal(badRep.ok, false);
    assert.equal(badRep.cases[0]?.code, "ensures-failed");
  }
});

test("main-CLI prove commands drop experimental stamp, accept deprecated --experimental=prove no-op, and warn on --smt-only", () => {
  const specPath = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
  const casesPath = join(FIXTURES, "0grep-count_lf_scalar.cases.json");
  const hexPath = join(FIXTURES, "0grep-is_ascii_word_byte.hex");
  const wordSpecPath = join(FIXTURES, "0grep-is_ascii_word_byte.spec.json");

  // Directly on the main CLI without --experimental=prove: spec-check
  const chk = runZero(["spec-check", "--spec", specPath]);
  assert.equal(chk.status, 0, chk.stderr);
  assert.equal(chk.stderr, "");
  const chkJson = JSON.parse(chk.stdout) as Record<string, unknown>;
  assert.equal(chkJson["ok"], true);
  assert.equal("experimental" in chkJson, false);
  assert.equal(chkJson["folds"], 1);

  // Directly on the main CLI: spec-fmt
  const fmt = runZero(["spec-fmt", "--spec", specPath]);
  assert.equal(fmt.status, 0, fmt.stderr);
  assert.equal(fmt.stderr, "");
  assert.match(fmt.stdout, /fold lf_count/);

  // Directly on the main CLI: spec-eval
  const ev = runZero(["spec-eval", "--spec", specPath, "--cases", casesPath]);
  assert.equal(ev.status, 0, ev.stderr);
  assert.equal(ev.stderr, "");
  const evJson = JSON.parse(ev.stdout) as Record<string, unknown>;
  assert.equal(evJson["ok"], true);
  assert.equal("experimental" in evJson, false);
  assert.equal(evJson["passed"], 5);

  // Legacy --experimental=prove is accepted as a no-op with a deprecation warning on stderr
  const depFlag = runZero(["--experimental=prove", "spec-check", "--spec", specPath]);
  assert.equal(depFlag.status, 0, depFlag.stderr);
  assert.match(depFlag.stderr, /--experimental=prove is deprecated/);
  const depFlagJson = JSON.parse(depFlag.stdout) as Record<string, unknown>;
  assert.equal(depFlagJson["ok"], true);
  assert.equal("experimental" in depFlagJson, false);

  // Legacy ZERO_EXPERIMENTAL=prove is also accepted as a no-op with a deprecation warning on stderr
  const depEnv = runZero(["spec-eval", "--spec", specPath, "--cases", casesPath], { ZERO_EXPERIMENTAL: "prove" });
  assert.equal(depEnv.status, 0, depEnv.stderr);
  assert.match(depEnv.stderr, /--experimental=prove is deprecated/);
  const depEnvJson = JSON.parse(depEnv.stdout) as Record<string, unknown>;
  assert.equal(depEnvJson["ok"], true);
  assert.equal("experimental" in depEnvJson, false);

  // --smt-only emits a deprecation warning on stderr while preserving JSON stdout
  const wordHintsPath = join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json");
  const smtOnly = runZero(["prove", "--hex", hexPath, "--spec", wordSpecPath, "--hints", wordHintsPath, "--smt-only", "--solver", "none"]);
  assert.equal(smtOnly.status, 1);
  assert.match(smtOnly.stderr, /--smt-only is deprecated/);
  const smtOnlyJson = JSON.parse(smtOnly.stdout) as Record<string, unknown>;
  assert.equal(smtOnlyJson["verdict"], "UNPROVED");
  assert.equal("experimental" in smtOnlyJson, false);
});

test("security regression: nested quantifiers share one global evaluation work budget", () => {
  // 3 nested forall_u64 over [0, 100) = 1,000,000 steps; each single range (100) is far below 65536
  const nestedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u64" }],
      returns: [{ name: "ok", sort: "bool" }],
      requires: [],
      ensures: [
        {
          op: "forall_u64",
          var: "i",
          lo: { op: "lit", sort: "u64", v: 0 },
          hi: { op: "param", name: "n" },
          body: {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "param", name: "n" },
            body: {
              op: "forall_u64",
              var: "k",
              lo: { op: "lit", sort: "u64", v: 0 },
              hi: { op: "param", name: "n" },
              body: { op: "result", name: "ok" },
            },
          },
        },
      ],
    }),
    null,
  );
  assert.equal(nestedSpec.ok, true);
  if (!nestedSpec.ok) return;
  const t0 = Date.now();
  const rep = evaluateCasesJson(
    nestedSpec.spec,
    JSON.stringify({ cases: [{ name: "cubic_100", inputs: { n: 100 }, expected: { ok: true } }] }),
  );
  const elapsedMs = Date.now() - t0;
  assert.equal(rep.ok, false);
  assert.equal(rep.cases[0]?.code, "concrete-eval-bound");
  assert.ok(elapsedMs < 5000, `expected fast shared-budget stop, took ${String(elapsedMs)}ms`);

  // 20-deep zero-length fold chain: f_i.init = add(fold_at(f_{i-1}, 0), fold_at(f_{i-1}, 0)) = 2^20 calls
  const folds: unknown[] = [
    {
      name: "f0",
      elem: "u8",
      ptr: "p",
      count: "n",
      init: { op: "lit", sort: "u64", v: 1 },
      step: { op: "acc" },
    },
  ];
  for (let i = 1; i <= 20; i++) {
    folds.push({
      name: `f${String(i)}`,
      elem: "u8",
      ptr: "p",
      count: "n",
      init: {
        op: "add",
        a: { op: "fold_at", name: `f${String(i - 1)}`, index: { op: "lit", sort: "u64", v: 0 } },
        b: { op: "fold_at", name: `f${String(i - 1)}`, index: { op: "lit", sort: "u64", v: 0 } },
      },
      step: { op: "acc" },
    });
  }
  const zeroFoldSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      folds,
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "fold_at", name: "f20", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    }),
    null,
  );
  assert.equal(zeroFoldSpec.ok, true, zeroFoldSpec.ok ? "" : zeroFoldSpec.message);
  if (!zeroFoldSpec.ok) return;
  const t1 = Date.now();
  const zRep = evaluateCasesJson(
    zeroFoldSpec.spec,
    JSON.stringify({ cases: [{ name: "zero_fold_dag", inputs: { p_hex: "", n: 0 }, expected: { out: 0 } }] }),
  );
  const zElapsed = Date.now() - t1;
  assert.equal(zRep.ok, false);
  assert.equal(zRep.cases[0]?.code, "concrete-eval-bound");
  assert.ok(zElapsed < 5000, `expected fast zero-length fold budget stop, took ${String(zElapsed)}ms`);
});

test("review regressions: arithmetic span_bytes, oversized buffer reads, fold_at past count, disjoint_pairs", () => {
  // 1. Arithmetic span_bytes from catalog/core/sort_u64@0.0.0/x86_64: mul(param(count), 8)
  const sortContract = JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/sort_u64@0.0.0/x86_64")));
  const sortSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "load_u8", mem: "pre", ptr: "arr", off: { op: "lit", sort: "u64", v: 16 } }, b: { op: "lit", sort: "u8", v: 0 } }],
    }),
    sortContract,
  );
  assert.equal(sortSpec.ok, true, sortSpec.ok ? "" : sortSpec.message);
  if (sortSpec.ok) {
    // Undersized buffer (12B < count*8 = 16B) rejected
    const under = evaluateCasesJson(
      sortSpec.spec,
      JSON.stringify({ cases: [{ name: "undersized", inputs: { arr_hex: "00".repeat(12), count: 2 }, expected: {} }] }),
    );
    assert.equal(under.ok, false);
    assert.equal(under.cases[0]?.code, "contract-precondition-failed");

    // Oversized fixture buffer (24B) cannot read past declared span (count*8 = 16B)
    const pastSpan = evaluateCasesJson(
      sortSpec.spec,
      JSON.stringify({ cases: [{ name: "past_span", inputs: { arr_hex: "00".repeat(24), count: 2 }, expected: {} }] }),
    );
    assert.equal(pastSpan.ok, false);
    assert.equal(pastSpan.cases[0]?.code, "out-of-span-load");
  }

  // 2. Oversized fixture buffer with span_param: load_u8 past declared len fails closed
  const spanLoadSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "b", sort: "u8" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 4 } }, b: { op: "result", name: "b" } }],
    }),
    null,
  );
  assert.equal(spanLoadSpec.ok, true);
  if (spanLoadSpec.ok) {
    const rep = evaluateCasesJson(
      spanLoadSpec.spec,
      JSON.stringify({ cases: [{ name: "oversized_buf", inputs: { p_hex: "0102030405060708090a", len: 3 }, expected: { b: 5 } }] }),
    );
    assert.equal(rep.ok, false);
    assert.equal(rep.cases[0]?.code, "out-of-span-load");
  }

  // 3. fold_at index past declared fold count fails closed even if buffer has extra bytes
  const foldPastSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "c", sort: "u64" }],
      folds: [
        {
          name: "lf_count",
          elem: "u8",
          ptr: "p",
          count: "len",
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "add", a: { op: "acc" }, b: { op: "lit", sort: "u64", v: 1 } },
        },
      ],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "c" }, b: { op: "fold_at", name: "lf_count", index: { op: "lit", sort: "u64", v: 4 } } }],
    }),
    null,
  );
  assert.equal(foldPastSpec.ok, true);
  if (foldPastSpec.ok) {
    const rep = evaluateCasesJson(
      foldPastSpec.spec,
      JSON.stringify({ cases: [{ name: "fold_past_count", inputs: { p_hex: "0a0a0a0a0a0a", len: 2 }, expected: { c: 4 } }] }),
    );
    assert.equal(rep.ok, false);
    assert.equal(rep.cases[0]?.code, "out-of-span-load");
  }

  // 4. memory.disjoint_pairs enforced on catalog/core/memcpy@0.0.0/x86_64
  const memcpyContract = JSON.stringify(readCatalogContract(join(ROOT, "catalog/core/memcpy@0.0.0/x86_64")));
  const memcpySpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "dst_out" }, b: { op: "param", name: "dst" } }],
    }),
    memcpyContract,
  );
  assert.equal(memcpySpec.ok, true, memcpySpec.ok ? "" : memcpySpec.message);
  if (memcpySpec.ok) {
    const okRep = evaluateCasesJson(
      memcpySpec.spec,
      JSON.stringify({
        cases: [{
          name: "disjoint",
          inputs: { dst_hex: "00000000", src_hex: "01020304", len: 4, dst_base: "0x10000", src_base: "0x20000" },
          expected: { dst_out: "0x10000", dst_post_hex: "01020304" },
        }],
      }),
    );
    assert.equal(okRep.ok, true, JSON.stringify(okRep));

    const overlapRep = evaluateCasesJson(
      memcpySpec.spec,
      JSON.stringify({
        cases: [{
          name: "overlapping",
          inputs: { dst_hex: "00000000", src_hex: "01020304", len: 4, dst_base: "0x10000", src_base: "0x10002" },
          expected: { dst_out: "0x10000", dst_post_hex: "01020304" },
        }],
      }),
    );
    assert.equal(overlapRep.ok, false);
    assert.equal(overlapRep.cases[0]?.code, "contract-precondition-failed");
  }
});

test("L2 x86-64 SMT prover: deterministic VC emission, negative fail-closed checks, and live z3 proofs", () => {
  // 1. Deterministic VC emission via CLI (--solver none --emit-smt2) on 3 real routines
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-l2-"));
  try {
    const wordHex = join(FIXTURES, "0grep-is_ascii_word_byte.hex");
    const wordSpec = join(FIXTURES, "0grep-is_ascii_word_byte.spec.json");
    const wordHints = join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json");

    const emitA = runZero(
      ["--experimental=prove", "prove", "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints, "--solver", "none", "--emit-smt2", tmpDir],
    );
    assert.equal(emitA.status, 1, emitA.stderr);
    const repA = JSON.parse(emitA.stdout) as { ok: boolean; verdict: string; code: string; vc_set_sha256: string; vcs: { name: string }[] };
    assert.equal(repA.ok, false);
    assert.equal(repA.verdict, "UNPROVED");
    assert.equal(repA.code, "prove-no-solver");
    assert.ok(repA.vcs.length >= 2);
    assert.ok(readFileSync(join(tmpDir, "vc_non_vacuity.smt2"), "utf8").includes("(check-sat)"));

    const emitB = runZero(
      ["--experimental=prove", "prove", "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints, "--solver", "none"],
    );
    assert.equal(emitB.status, 1, emitB.stderr);
    const repB = JSON.parse(emitB.stdout) as { ok: boolean; verdict: string; vc_set_sha256: string };
    assert.equal(repB.ok, false);
    assert.equal(repB.verdict, "UNPROVED");
    assert.equal(repA.vc_set_sha256, repB.vc_set_sha256);

    // 2. Fail-closed negative checks (no solver required):
    // 2a. Unmodeled instruction (`0f 05` syscall) -> UNMODELED
    const spWord = parseAndValidateSpec(readFileSync(wordSpec, "utf8"), null);
    assert.equal(spWord.ok, true);
    if (!spWord.ok) return;
    const hWord = parseProofHints(readFileSync(wordHints, "utf8"), spWord.spec);
    assert.equal(hWord.ok, true);
    if (!hWord.ok) return;
    const unmod = emitX64ProofVcs([0x0f, 0x05, 0xc3], spWord.spec, hWord.hints);
    assert.equal(unmod.ok, false);
    if (!unmod.ok) assert.equal(unmod.code, "prove-unmodeled-insn");

    // 2b. Loop without invariant -> prove-missing-invariant
    const lfSpec = parseAndValidateSpec(readFixture("0grep-count_lf_scalar.spec.json"), null);
    assert.equal(lfSpec.ok, true);
    if (!lfSpec.ok) return;
    const lfBytes = [
      0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x16, 0x31, 0xd2, 0x0f, 0xb6, 0x0c, 0x17, 0x83, 0xf9, 0x0a,
      0x75, 0x03, 0x48, 0xff, 0xc0, 0x48, 0xff, 0xc2, 0x48, 0x39, 0xf2, 0x72, 0xec, 0xc3,
    ];
    const noInv = emitX64ProofVcs(lfBytes, lfSpec.spec, null);
    assert.equal(noInv.ok, false);
    if (!noInv.ok) assert.equal(noInv.code, "prove-missing-invariant");

    // 2c. Loop invariant without termination ranking -> prove-missing-ranking
    const noRankHints = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", len: "rsi" },
        ret_bindings: { count: "rax" },
        invariants: [
          {
            offset: "0x09",
            expr: { op: "ult", a: { op: "reg", name: "rdx", sort: "u64" }, b: { op: "param", name: "len" } },
          },
        ],
      }),
      lfSpec.spec,
    );
    assert.equal(noRankHints.ok, true);
    if (noRankHints.ok) {
      const noRank = emitX64ProofVcs(lfBytes, lfSpec.spec, noRankHints.hints);
      assert.equal(noRank.ok, false);
      if (!noRank.ok) assert.equal(noRank.code, "prove-missing-ranking");
    }

    // 2d. Invalid hints (unknown key, unknown param, invalid reg) fail closed
    assert.equal(parseProofHints('{"schema":"zerolang-proof-hints-v1","target":"linux-x86_64","extra":1}', spWord.spec).ok, false);
    assert.equal(parseProofHints('{"schema":"zerolang-proof-hints-v1","target":"linux-x86_64","reg_bindings":{"nope":"al"}}', spWord.spec).ok, false);
    assert.equal(parseProofHints('{"schema":"zerolang-proof-hints-v1","target":"linux-x86_64","reg_bindings":{"b":"notareg"}}', spWord.spec).ok, false);

    // 3. Live Z3 verification when z3 is on PATH (PROVED x3, REFUTED mutation, VACUOUS spec)
    const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
    const solverCheck = resolveSolver("z3");
    if (requireZ3 && !solverCheck.ok) {
      assert.fail(`ZERO_REQUIRE_Z3=1 is set, but z3 is unavailable: ${solverCheck.message}`);
    }
    if (solverCheck.ok) {
      // 3a. 0grep is_ascii_word_byte -> PROVED
      const pWord = runZero(
        ["--experimental=prove", "prove", "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints, "--solver", "z3"],
      );
      assert.equal(pWord.status, 0, pWord.stdout + pWord.stderr);
      const jWord = JSON.parse(pWord.stdout) as { ok: boolean; verdict: string; solver: string; solver_version: string };
      assert.equal(jWord.ok, true);
      assert.equal(jWord.verdict, "PROVED");
      assert.equal(jWord.solver, "z3");
      assert.ok(jWord.solver_version.length > 0);

      // 3b. 0grep count_lf_scalar (inductive fold + ranking measure) -> PROVED
      const pLf = runZero([
        "--experimental=prove", "prove",
        "--hex", join(FIXTURES, "0grep-count_lf_scalar.hex"),
        "--spec", join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json"),
        "--solver", "z3",
      ]);
      assert.equal(pLf.status, 0, pLf.stdout + pLf.stderr);
      assert.equal((JSON.parse(pLf.stdout) as { verdict: string }).verdict, "PROVED");

      // 3c. catalog/core/memchr@0.0.0/x86_64 (contract-imported + forall invariant + ranking) -> PROVED
      const pMemchr = runZero([
        "--experimental=prove", "prove",
        "--hex", join(ROOT, "catalog/core/memchr@0.0.0/x86_64/code.hex"),
        "--spec", join(FIXTURES, "core-memchr.spec.json"),
        "--contract", join(ROOT, "catalog/core/memchr@0.0.0/x86_64"),
        "--hints", join(FIXTURES, "core-memchr.x86_64.proof.json"),
        "--solver", "z3",
      ]);
      assert.equal(pMemchr.status, 0, pMemchr.stdout + pMemchr.stderr);
      assert.equal((JSON.parse(pMemchr.stdout) as { verdict: string }).verdict, "PROVED");

      // 3d. 1-byte mutation (`5f -> 5e`: '_' becomes '^') -> REFUTED
      const mutHex = join(tmpDir, "mut-word.hex");
      writeFileSync(mutHex, "3c 5e 74 15 0f b6 f8 83 ef 30 83 ff 09 76 0a 0c 20 2c 61 3c 19 76 02 f8 c3 f9 c3\n", "utf8");
      const pMut = runZero(
        ["--experimental=prove", "prove", "--hex", mutHex, "--spec", wordSpec, "--hints", wordHints, "--solver", "z3"],
      );
      assert.equal(pMut.status, 1);
      const jMut = JSON.parse(pMut.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jMut.ok, false);
      assert.equal(jMut.verdict, "REFUTED");
      assert.equal(jMut.code, "prove-refuted");

      // 3e. Vacuous spec (`requires: [false]`) -> VACUOUS
      const vacSpec = join(tmpDir, "vacuous.spec.json");
      writeFileSync(
        vacSpec,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "b", kind: "int", sort: "u8" }],
          returns: [{ name: "is_word", sort: "bool" }],
          requires: [{ op: "lit", sort: "bool", v: false }],
          ensures: [{ op: "lit", sort: "bool", v: false }],
        }),
        "utf8",
      );
      const pVac = runZero(
        ["--experimental=prove", "prove", "--hex", wordHex, "--spec", vacSpec, "--hints", wordHints, "--solver", "z3"],
      );
      assert.equal(pVac.status, 1);
      const jVac = JSON.parse(pVac.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jVac.ok, false);
      assert.equal(jVac.verdict, "VACUOUS");
      assert.equal(jVac.code, "prove-vacuous");
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("L2 security and soundness regressions: all 6 Security Review findings and 2 Agent Review threads", () => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  const z3Info = resolveSolver("z3");
  if (requireZ3 && !z3Info.ok) {
    assert.fail(`ZERO_REQUIRE_Z3=1 is set, but z3 is unavailable: ${z3Info.message}`);
  }
  const hasZ3 = z3Info.ok;

  function checkAllVcs(bytes: number[], specObj: unknown, hintsObj: unknown | null): {
    emit: ReturnType<typeof emitX64ProofVcs>;
    verdict: "PROVED" | "REFUTED" | "VACUOUS" | "NO_Z3" | "EMIT_ERR";
  } {
    const sp = parseAndValidateSpec(JSON.stringify(specObj), null);
    if (!sp.ok) assert.fail(sp.message);
    let hints = null;
    if (hintsObj !== null) {
      const hr = parseProofHints(JSON.stringify(hintsObj), sp.spec);
      if (!hr.ok) assert.fail(hr.message);
      hints = hr.hints;
    }
    const emit = emitX64ProofVcs(bytes, sp.spec, hints);
    if (!emit.ok) return { emit, verdict: "EMIT_ERR" };
    if (!hasZ3) return { emit, verdict: "NO_Z3" };
    for (const vc of emit.vcs) {
      const r = runSmt2("z3", vc.smt2, 5000);
      if (vc.kind === "non_vacuity") {
        if (r.status === "unsat") return { emit, verdict: "VACUOUS" };
        assert.equal(r.status, "sat", `non_vacuity expected sat, got ${r.status}: ${r.detail}`);
      } else {
        if (r.status === "sat") return { emit, verdict: "REFUTED" };
        assert.equal(r.status, "unsat", `VC ${vc.name} expected unsat, got ${r.status}: ${r.detail}`);
      }
    }
    return { emit, verdict: "PROVED" };
  }

  // Finding 1: schema rejects duplicate nested quantifier var names AND SMT layer still assigns distinct scoped binders defensively
  {
    const nestedDupJson = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{
        op: "forall_u64",
        var: "i",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "lit", sort: "u64", v: 3 },
        body: {
          op: "forall_u64",
          var: "i",
          lo: { op: "lit", sort: "u64", v: 0 },
          hi: { op: "var", name: "i" },
          body: { op: "lit", sort: "bool", v: false },
        },
      }],
    });
    const dupRes = parseAndValidateSpec(nestedDupJson, null);
    assert.equal(dupRes.ok, false);
    if (!dupRes.ok) assert.equal(dupRes.code, "spec-invalid");

    // Defense-in-depth: even a programmatically constructed AST with shadowed var names gets distinct qv_0 / qv_1
    const baseSpecRes = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }), null);
    if (!baseSpecRes.ok) assert.fail(baseSpecRes.message);
    const progFalseSpec: RoutineSpec = {
      ...baseSpecRes.spec,
      ensures: [{
        op: "quant",
        quant: "forall",
        varName: "i",
        lo: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false },
        hi: { op: "lit", sort: "u64", raw: "3", value: { lo: 3, hi: 0, bit64: 0 }, boolValue: false },
        body: {
          op: "quant",
          quant: "forall",
          varName: "i",
          lo: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false },
          hi: { op: "var", name: "i" },
          body: { op: "lit", sort: "bool", raw: "false", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false },
        },
      }],
    };
    const progEmit = emitX64ProofVcs([0xc3], progFalseSpec, null);
    assert.equal(progEmit.ok, true);
    if (progEmit.ok) {
      const proofVc = progEmit.vcs.find((v) => v.kind === "proof")!;
      assert.match(proofVc.smt2, /\(forall \(\(qv_0 /);
      assert.match(proofVc.smt2, /\(forall \(\(qv_1 /);
      assert.match(proofVc.smt2, /\(bvult qv_1 qv_0\)/);
      if (hasZ3) {
        const zr = runSmt2("z3", proofVc.smt2, 5000);
        assert.equal(zr.status, "sat");
      }
    }

    const nestedTrue = checkAllVcs([0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{
        op: "forall_u64",
        var: "i",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "lit", sort: "u64", v: 3 },
        body: {
          op: "forall_u64",
          var: "j",
          lo: { op: "lit", sort: "u64", v: 0 },
          hi: { op: "var", name: "i" },
          body: { op: "ult", a: { op: "var", name: "j" }, b: { op: "lit", sort: "u64", v: 2 } },
        },
      }],
    }, null);
    if (hasZ3) assert.equal(nestedTrue.verdict, "PROVED");
  }

  // Finding 2: 3-operand memory-immediate `imul rax, qword ptr [rdi], 5; ret` (`48 6b 07 05 c3`)
  {
    const imulBytes = [0x48, 0x6b, 0x07, 0x05, 0xc3];
    const good = checkAllVcs(imulBytes, {
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u64", access: "read", fixed_span: 8 }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "mul", a: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u64", v: 5 } },
      }],
    }, null);
    assert.equal(good.emit.ok, true);
    if (hasZ3) assert.equal(good.verdict, "PROVED");

    // Wrong postcondition `r == mem * 6` must refute
    const bad = checkAllVcs(imulBytes, {
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u64", access: "read", fixed_span: 8 }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "mul", a: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u64", v: 6 } },
      }],
    }, null);
    if (hasZ3) assert.equal(bad.verdict, "REFUTED");
  }

  // Finding 3: CPU-accurate shift/IMUL flags and unknown undefined flags
  {
    // 3a. `stc; mov eax, edi; shl eax, 1; jc +3; xor eax, eax; ret; mov eax, 1; ret`
    // Bytes: f9 | 89 f8 | d1 e0 | 72 03 | 31 c0 | c3 | b8 01 00 00 00 | c3
    const shlCfBytes = [0xf9, 0x89, 0xf8, 0xd1, 0xe0, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
    const shlCfOk = checkAllVcs(shlCfBytes, {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "lshr", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 31 } },
      }],
    }, null);
    assert.equal(shlCfOk.emit.ok, true);
    if (hasZ3) assert.equal(shlCfOk.verdict, "PROVED");

    const shlCfStale = checkAllVcs(shlCfBytes, {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
    }, null);
    if (hasZ3) assert.equal(shlCfStale.verdict, "REFUTED");

    // 3b. `xor eax, eax; shl eax, 2; jo +3; xor eax, eax; ret; mov eax, 1; ret` -> OF undefined for count > 1, cannot prove r == 0
    // Bytes: 31 c0 | c1 e0 02 | 70 03 | 31 c0 | c3 | b8 01 00 00 00 | c3
    const shlUndefOf = checkAllVcs([0x31, 0xc0, 0xc1, 0xe0, 0x02, 0x70, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
    }, null);
    assert.equal(shlUndefOf.emit.ok, true);
    if (shlUndefOf.emit.ok) {
      assert.match(shlUndefOf.emit.vcs[1]!.smt2, /\(declare-const uf_\d+ Bool\)/);
    }
    if (hasZ3) assert.equal(shlUndefOf.verdict, "REFUTED");

    // 3c. `xor eax, eax; imul eax, edi; jz +3; xor eax, eax; ret; mov eax, 1; ret` -> ZF undefined after IMUL, cannot prove r == 1
    // Bytes: 31 c0 | 0f af c7 | 74 03 | 31 c0 | c3 | b8 01 00 00 00 | c3
    const imulUndefZf = checkAllVcs([0x31, 0xc0, 0x0f, 0xaf, 0xc7, 0x74, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
    }, null);
    assert.equal(imulUndefZf.emit.ok, true);
    if (hasZ3) assert.equal(imulUndefZf.verdict, "REFUTED");

    // 3d. `mov eax, 0x40000000; imul eax, edi; jo +3; xor eax, eax; ret; mov eax, 1; ret` with x == 2 -> OF == 1 proved
    // Bytes: b8 00 00 00 40 | 0f af c7 | 70 03 | 31 c0 | c3 | b8 01 00 00 00 | c3
    const imulOfProved = checkAllVcs([0xb8, 0x00, 0x00, 0x00, 0x40, 0x0f, 0xaf, 0xc7, 0x70, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 2 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
    }, null);
    assert.equal(imulOfProved.emit.ok, true);
    if (hasZ3) assert.equal(imulOfProved.verdict, "PROVED");

    // 3e. 8-bit and 16-bit SHL/SHR with count == operand width leave CF undefined (Intel SDM)
    // `mov eax, edi; shl al, 8; jc +3; xor eax, eax; ret; mov eax, 1; ret`
    const shl8EqW = checkAllVcs([0x89, 0xf8, 0xc0, 0xe0, 0x08, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "bitand", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 1 } } }],
    }, null);
    assert.equal(shl8EqW.emit.ok, true);
    if (hasZ3) assert.equal(shl8EqW.verdict, "REFUTED");

    // `mov eax, edi; shr al, 8; jc +3; xor eax, eax; ret; mov eax, 1; ret`
    const shr8EqW = checkAllVcs([0x89, 0xf8, 0xc0, 0xe8, 0x08, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "bitand", a: { op: "lshr", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 7 } }, b: { op: "lit", sort: "u32", v: 1 } } }],
    }, null);
    assert.equal(shr8EqW.emit.ok, true);
    if (hasZ3) assert.equal(shr8EqW.verdict, "REFUTED");

    // `mov eax, edi; shl ax, 16; jc +3; xor eax, eax; ret; mov eax, 1; ret`
    const shl16EqW = checkAllVcs([0x89, 0xf8, 0x66, 0xc1, 0xe0, 0x10, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "bitand", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 1 } } }],
    }, null);
    assert.equal(shl16EqW.emit.ok, true);
    if (hasZ3) assert.equal(shl16EqW.verdict, "REFUTED");

    // Variable CL 8-bit shift: `mov eax, edi; mov ecx, esi; shl al, cl; jc +3; xor eax, eax; ret; mov eax, 1; ret`
    const shl8ClBytes = [0x89, 0xf8, 0x89, 0xf1, 0xd2, 0xe0, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
    const shl8Cl8 = checkAllVcs(shl8ClBytes, {
      schema: "zerolang-spec-v1",
      params: [
        { name: "x", kind: "int", sort: "u32" },
        { name: "s", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "s" }, b: { op: "lit", sort: "u32", v: 8 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "bitand", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 1 } } }],
    }, null);
    assert.equal(shl8Cl8.emit.ok, true);
    if (hasZ3) assert.equal(shl8Cl8.verdict, "REFUTED");

    const shl8Cl7 = checkAllVcs(shl8ClBytes, {
      schema: "zerolang-spec-v1",
      params: [
        { name: "x", kind: "int", sort: "u32" },
        { name: "s", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "s" }, b: { op: "lit", sort: "u32", v: 7 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "bitand", a: { op: "lshr", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 1 } }, b: { op: "lit", sort: "u32", v: 1 } } }],
    }, null);
    assert.equal(shl8Cl7.emit.ok, true);
    if (hasZ3) assert.equal(shl8Cl7.verdict, "PROVED");
  }

  // Finding 4: chained `lets` share SMT constants linearly (no 2^N blowup) + fail-closed term-size budget
  {
    const letsObj: Record<string, unknown> = {
      l0: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } },
    };
    for (let i = 1; i <= 28; i++) {
      const prev = "l" + String(i - 1);
      letsObj["l" + String(i)] = { op: "add", a: { op: "let", name: prev }, b: { op: "let", name: prev } };
    }
    const t0 = Date.now();
    const res = checkAllVcs([0x48, 0x89, 0xf8, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      lets: letsObj,
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
    }, null);
    const dt = Date.now() - t0;
    assert.equal(res.emit.ok, true);
    assert.ok(dt < 5000, `28-step doubling let chain should be fast, took ${String(dt)}ms`);
    if (res.emit.ok) {
      assert.ok(res.emit.vcs[1]!.smt2.length < 16384, `shared let chain SMT should stay compact, got ${String(res.emit.vcs[1]!.smt2.length)} chars`);
    }
    if (hasZ3) assert.equal(res.verdict, "PROVED");

    // Term-size budget fails closed on huge unshared expressions
    const bigArgs: unknown[] = [];
    for (let i = 0; i < 6000; i++) {
      bigArgs.push({ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: i } });
    }
    const bigSpec = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "or", args: bigArgs }],
    }), null);
    assert.equal(bigSpec.ok, true);
    if (bigSpec.ok) {
      const bigEmit = emitX64ProofVcs([0x48, 0x89, 0xf8, 0xc3], bigSpec.spec, null);
      assert.equal(bigEmit.ok, false);
      if (!bigEmit.ok) assert.equal(bigEmit.code, "prove-term-budget");
    }
  }

  // Finding 5: two-cutpoint cycle `0x1 -> 0x4 -> 0x1` requires ranking on EVERY cyclic edge
  {
    // 0x0: nop (90); 0x1: jmp 0x4 (eb 01); 0x3: ret (c3); 0x4: jmp 0x1 (eb fb)
    const twoCutLoop = [0x90, 0xeb, 0x01, 0xc3, 0xeb, 0xfb];
    const loopSpecObj = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: false }],
    };
    const noRank = checkAllVcs(twoCutLoop, loopSpecObj, {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      invariants: [
        { offset: "0x1", expr: { op: "lit", sort: "bool", v: true } },
        { offset: "0x4", expr: { op: "lit", sort: "bool", v: true } },
      ],
    });
    assert.equal(noRank.emit.ok, false);
    if (!noRank.emit.ok) assert.equal(noRank.emit.code, "prove-missing-ranking");

    const equalRank = checkAllVcs(twoCutLoop, loopSpecObj, {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      invariants: [
        { offset: "0x1", expr: { op: "lit", sort: "bool", v: true }, ranking: { op: "lit", sort: "u64", v: 1 } },
        { offset: "0x4", expr: { op: "lit", sort: "bool", v: true }, ranking: { op: "lit", sort: "u64", v: 1 } },
      ],
    });
    assert.equal(equalRank.emit.ok, true);
    if (hasZ3) assert.equal(equalRank.verdict, "REFUTED");
  }

  // Finding 6: SMT-LIB2 injection blocked by schema validation, generated SMT names, and strict single-line solver parser
  {
    const badFold = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [{
        name: 'f) (echo "unsat") (declare-fun g',
        elem: "u8",
        ptr: "p",
        count: "n",
        init: { op: "lit", sort: "u64", v: 0 },
        step: { op: "acc" },
      }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }), null);
    assert.equal(badFold.ok, false);
    if (!badFold.ok) assert.equal(badFold.code, "spec-invalid");

    const badQuant = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{
        op: "forall_u64",
        var: 'i) (echo "unsat")',
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "param", name: "n" },
        body: { op: "lit", sort: "bool", v: true },
      }],
    }), null);
    assert.equal(badQuant.ok, false);
    if (!badQuant.ok) assert.equal(badQuant.code, "spec-invalid");

    if (hasZ3) {
      const forged = runSmt2("z3", '(echo "unsat")\n(assert true)\n(check-sat)\n', 5000);
      assert.equal(forged.status, "error");
    }
  }

  // Agent Review Thread 1 (PRRT_kwDOSejWrM7GjbMv): fold spec requiring len == 5 is NOT forced to len == 2 (not VACUOUS)
  {
    const len5Fold = checkAllVcs([0x31, 0xc0, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [{
        name: "zeros",
        elem: "u8",
        ptr: "p",
        count: "len",
        init: { op: "lit", sort: "u64", v: 0 },
        step: { op: "acc" },
      }],
      requires: [{ op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 5 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "zeros", index: { op: "param", name: "len" } } }],
    }, null);
    assert.equal(len5Fold.emit.ok, true);
    if (hasZ3) assert.equal(len5Fold.verdict, "PROVED");
  }

  // Agent Review Thread 2 (PRRT_kwDOSejWrM7GjbMz): spec shift count masks mod width (parity with spec-eval)
  {
    // `mov eax, edi; mov ecx, esi; shl eax, cl; ret` (`89 f8 89 f1 d3 e0 c3`)
    const shlMask = checkAllVcs([0x89, 0xf8, 0x89, 0xf1, 0xd3, 0xe0, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [
        { name: "x", kind: "int", sort: "u32" },
        { name: "s", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "s" }, b: { op: "lit", sort: "u32", v: 33 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "shl", a: { op: "param", name: "x" }, b: { op: "param", name: "s" } } }],
    }, null);
    assert.equal(shlMask.emit.ok, true);
    if (hasZ3) assert.equal(shlMask.verdict, "PROVED");
  }

  // Agent Review Thread 3 (PRRT_kwDOSejWrM7GjpZZ): fold shifts use actual accSort (u32) and elemSort (u64le), not hardcoded u64/u8
  {
    const u32AccFold = checkAllVcs([0x31, 0xc0, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      folds: [{
        name: "f32",
        elem: "u8",
        ptr: "p",
        count: "len",
        init: { op: "lit", sort: "u32", v: 0 },
        step: { op: "shl", a: { op: "acc" }, b: { op: "lit", sort: "u32", v: 1 } },
      }],
      requires: [{ op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "f32", index: { op: "param", name: "len" } } }],
    }, null);
    assert.equal(u32AccFold.emit.ok, true);
    if (hasZ3) assert.equal(u32AccFold.verdict, "PROVED");

    const u64ElemFold = checkAllVcs([0x31, 0xc0, 0xc3], {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u64", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [{
        name: "f64",
        elem: "u64le",
        ptr: "p",
        count: "len",
        init: { op: "lit", sort: "u64", v: 0 },
        step: { op: "add", a: { op: "acc" }, b: { op: "lshr", a: { op: "elem" }, b: { op: "lit", sort: "u64", v: 1 } } },
      }],
      requires: [{ op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "f64", index: { op: "param", name: "len" } } }],
    }, null);
    assert.equal(u64ElemFold.emit.ok, true);
    if (hasZ3) assert.equal(u64ElemFold.verdict, "PROVED");
  }

  // Round-2 Security Finding 1: iterative Tarjan SCC handles 15,000-node chains without stack overflow, and cutpoint cap fails closed
  {
    const chainLen = 15_000;
    const nodes: number[] = [];
    const adj = new Map<number, Set<number>>();
    for (let i = 0; i < chainLen; i++) {
      nodes.push(i);
      adj.set(i, i + 1 < chainLen ? new Set<number>([i + 1]) : new Set<number>());
    }
    const sccChain = computeCutpointSccs(nodes, adj);
    assert.equal(sccChain.size, chainLen);
    assert.notEqual(sccChain.get(0), sccChain.get(chainLen - 1));

    // Close the 15,000-node chain into a single cycle -> 1 SCC
    (adj.get(chainLen - 1) as Set<number>).add(0);
    const sccCycle = computeCutpointSccs(nodes, adj);
    assert.equal(sccCycle.get(0), sccCycle.get(chainLen - 1));

    // Hints parser refuses > MAX_CUTPOINTS invariants
    const simpleSp = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }), null);
    if (!simpleSp.ok) assert.fail(simpleSp.message);
    const tooManyInvs = [];
    for (let i = 0; i <= MAX_CUTPOINTS; i++) {
      tooManyInvs.push({ offset: i, expr: { op: "lit", sort: "bool", v: true } });
    }
    const hTooMany = parseProofHints(JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      invariants: tooManyInvs,
    }), simpleSp.spec);
    assert.equal(hTooMany.ok, false);
    if (!hTooMany.ok) assert.equal(hTooMany.code, "hints-invalid");

    // Emitter also refuses > MAX_CUTPOINTS programmatically
    const nopBytes: number[] = [];
    const progInvs = [];
    for (let i = 0; i <= MAX_CUTPOINTS; i++) {
      nopBytes.push(0x90);
      progInvs.push({
        offset: i,
        label: null,
        expr: { op: "lit" as const, sort: "bool" as const, raw: "true", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: true },
        ranking: null,
      });
    }
    nopBytes.push(0xc3);
    const emTooMany = emitX64ProofVcs(nopBytes, simpleSp.spec, {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      regBindings: [],
      retBindings: [],
      invariants: progInvs,
    });
    assert.equal(emTooMany.ok, false);
    if (!emTooMany.ok) assert.equal(emTooMany.code, "prove-cutpoint-limit");
  }

  // Round-2 Security Finding 2: duplicate fold, duplicate let, and duplicate nested quantifier names fail closed in schema validation
  {
    const dupFold = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [
        { name: "f", elem: "u8", ptr: "p", count: "n", init: { op: "lit", sort: "u64", v: 0 }, step: { op: "acc" } },
        { name: "f", elem: "u8", ptr: "p", count: "n", init: { op: "lit", sort: "u64", v: 1 }, step: { op: "acc" } },
      ],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "f", index: { op: "param", name: "n" } } }],
    }), null);
    assert.equal(dupFold.ok, false);
    if (!dupFold.ok) assert.equal(dupFold.code, "spec-invalid");

    const dupLetRaw = '{"schema":"zerolang-spec-v1","params":[{"name":"x","kind":"int","sort":"u64"}],"returns":[{"name":"r","sort":"u64"}],"lets":{"a":{"op":"lit","sort":"u64","v":0},"a":{"op":"lit","sort":"u64","v":1}},"requires":[],"ensures":[{"op":"eq","a":{"op":"result","name":"r"},"b":{"op":"let","name":"a"}}]}';
    const dupLet = parseAndValidateSpec(dupLetRaw, null);
    assert.equal(dupLet.ok, false);

    // Duplicate param name imported via --contract (rdi 'x' int + rsi 'x' ptr) must fail closed
    const memchrBase = readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")) as {
      abi: { params: unknown[]; returns: unknown[] };
    };
    const dupParamContract = structuredClone(memchrBase);
    dupParamContract.abi.params = [
      { reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 },
      { reg: "rsi", name: "x", kind: "ptr", access: "read", span_bytes: { op: "const", value: 8 }, nullable: false, align: 1 },
    ];
    const dupContractParamSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "found" }, b: { op: "param", name: "x" } }],
      }),
      JSON.stringify(dupParamContract),
    );
    assert.equal(dupContractParamSpec.ok, false);
    if (!dupContractParamSpec.ok) assert.match(dupContractParamSpec.message, /duplicate parameter name/);

    // Duplicate return name imported via --contract (rax 'out' + rdx 'out') must fail closed
    const dupRetContract = structuredClone(memchrBase);
    dupRetContract.abi.params = [
      { reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 },
    ];
    dupRetContract.abi.returns = [
      { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 1000 },
      { reg: "rdx", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 1000 },
    ];
    const dupContractRetSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      }),
      JSON.stringify(dupRetContract),
    );
    assert.equal(dupContractRetSpec.ok, false);
    if (!dupContractRetSpec.ok) assert.match(dupContractRetSpec.message, /duplicate return name/);

    // End-to-end CLI repro: --contract with duplicate param 'x' (rdi int + rsi ptr) or duplicate return 'out'
    // on `mov rax, rsi; ret` (48 89 f0 c3) must fail closed on spec-check, spec-eval, and prove.
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-dup-contract-"));
    try {
      const hexFile = join(tmpDir, "r.hex");
      const specFile = join(tmpDir, "s.spec.json");
      const casesFile = join(tmpDir, "c.cases.json");
      const pContractFile = join(tmpDir, "dup-param.contract.json");
      const rContractFile = join(tmpDir, "dup-ret.contract.json");
      writeFileSync(hexFile, "48 89 f0 c3\n", "utf8");
      writeFileSync(specFile, JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "found" }, b: { op: "param", name: "x" } }],
      }), "utf8");
      writeFileSync(casesFile, JSON.stringify({ cases: [{ name: "c0", inputs: { x: 1 }, expected: { found: 1 } }] }), "utf8");
      writeFileSync(pContractFile, JSON.stringify(dupParamContract), "utf8");
      writeFileSync(rContractFile, JSON.stringify(dupRetContract), "utf8");

      const cCheck = runZero(["--experimental=prove", "spec-check", "--spec", specFile, "--contract", pContractFile]);
      assert.equal(cCheck.status, 1);
      assert.equal(JSON.parse(cCheck.stdout).code, "contract-invalid");

      const cEval = runZero(["--experimental=prove", "spec-eval", "--spec", specFile, "--contract", pContractFile, "--cases", casesFile]);
      assert.equal(cEval.status, 1);
      assert.equal(JSON.parse(cEval.stdout).code, "contract-invalid");

      const cProve = runZero(["prove", "--hex", hexFile, "--spec", specFile, "--contract", pContractFile, "--solver", "none"]);
      assert.equal(cProve.status, 1);
      assert.equal(JSON.parse(cProve.stdout).code, "contract-invalid");

      const rProve = runZero(["prove", "--hex", hexFile, "--spec", specFile, "--contract", rContractFile, "--solver", "none"]);
      assert.equal(rProve.status, 1);
      assert.equal(JSON.parse(rProve.stdout).code, "contract-invalid");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }

    // Defensive check: programmatic emitX64ProofVcs also refuses duplicate params/returns even if parseAndValidateSpec is bypassed
    const validBase = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      }),
      null,
    );
    assert.equal(validBase.ok, true);
    if (validBase.ok) {
      const badEmit = emitX64ProofVcs([0x48, 0x89, 0xf0, 0xc3], {
        ...validBase.spec,
        params: [
          { name: "x", kind: "int", sort: "u64", min: null, max: null },
          { name: "x", kind: "ptr", elem: "u8", access: "read", spanExpr: null, spanParam: null, fixedSpan: 8, nullable: false },
        ],
      }, null);
      assert.equal(badEmit.ok, false);
      if (!badEmit.ok) assert.match(badEmit.message, /duplicate parameter name/);
    }
  }

  // Register-binding soundness regressions on `mov rax, rdi; ret` (48 89 f8 c3):
  {
    const movRaxRdiRet = [0x48, 0x89, 0xf8, 0xc3];
    const movRaxRsiRet = [0x48, 0x89, 0xf0, 0xc3];

    // (1) Duplicate / overlapping reg_bindings (x -> rdi, y -> rdi; and x -> rdi, y -> edi; and default x -> rdi + hint y -> rdi)
    const twoParamSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u64" },
          { name: "y", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "y" } }],
      }),
      null,
    );
    assert.equal(twoParamSpecRes.ok, true);
    if (twoParamSpecRes.ok) {
      const dupSameHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "rdi", y: "rdi" },
        }),
        twoParamSpecRes.spec,
      );
      assert.equal(dupSameHints.ok, false);
      if (!dupSameHints.ok) assert.equal(dupSameHints.code, "hints-duplicate-reg");

      const dupSubregHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "rdi", y: "edi" },
        }),
        twoParamSpecRes.spec,
      );
      assert.equal(dupSubregHints.ok, false);
      if (!dupSubregHints.ok) assert.equal(dupSubregHints.code, "hints-duplicate-reg");

      // Mixed default (x -> rdi) + hint override (y -> rdi) must fail closed in buildBindings
      const mixedCollisionHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { y: "rdi" },
        }),
        twoParamSpecRes.spec,
      );
      assert.equal(mixedCollisionHints.ok, true);
      if (mixedCollisionHints.ok) {
        const em = emitX64ProofVcs(movRaxRdiRet, twoParamSpecRes.spec, mixedCollisionHints.hints);
        assert.equal(em.ok, false);
        if (!em.ok) assert.equal(em.code, "prove-duplicate-reg-binding");
      }
    }

    // (2) 7th parameter without explicit reg binding maps to SysV AMD64 stack slot `[rsp + 8]`
    // (NOT silent fallback to `rdi`): `mov rax, rdi; ret` must be refuted, while `mov rax, [rsp+8]; ret` proves.
    const sevenParamSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p0", kind: "int", sort: "u64" },
          { name: "p1", kind: "int", sort: "u64" },
          { name: "p2", kind: "int", sort: "u64" },
          { name: "p3", kind: "int", sort: "u64" },
          { name: "p4", kind: "int", sort: "u64" },
          { name: "p5", kind: "int", sort: "u64" },
          { name: "p6", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "p6" } }],
      }),
      null,
    );
    assert.equal(sevenParamSpecRes.ok, true);
    if (sevenParamSpecRes.ok) {
      const emWrong = emitX64ProofVcs(movRaxRdiRet, sevenParamSpecRes.spec, null);
      assert.equal(emWrong.ok, true);
      const movRaxRsp8Ret = [0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3]; // mov rax, [rsp+8]; ret
      const emRight = emitX64ProofVcs(movRaxRsp8Ret, sevenParamSpecRes.spec, null, false, true);
      assert.equal(emRight.ok, true);
      const avail = resolveSolver("z3");
      if (avail.ok && emWrong.ok && emRight.ok) {
        const wrongPost = emWrong.vcs.filter((v) => v.kind === "proof");
        assert.ok(wrongPost.some((v) => runSmt2(avail.solver, v.smt2, 10_000).status === "sat"), "mov rax, rdi must NOT prove out == p6");
        for (const v of emRight.vcs) {
          const st = runSmt2(avail.solver, v.smt2, 10_000);
          assert.equal(st.status, v.kind === "non_vacuity" ? "sat" : "unsat", `SysV 7th arg VC ${v.name}`);
        }
      }
    }

    // 3rd return without explicit ret binding must also fail closed (no silent aliasing to rdx)
    const threeRetSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [
          { name: "r0", sort: "u64" },
          { name: "r1", sort: "u64" },
          { name: "r2", sort: "u64" },
        ],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r0" }, b: { op: "param", name: "x" } }],
      }),
      null,
    );
    assert.equal(threeRetSpecRes.ok, true);
    if (threeRetSpecRes.ok) {
      const em = emitX64ProofVcs(movRaxRdiRet, threeRetSpecRes.spec, null);
      assert.equal(em.ok, false);
      if (!em.ok) assert.equal(em.code, "prove-abi-overflow");
    }

    // (3) Contract-declared register (`rsi` at index 0) must be honored, NOT replaced by positional `rdi`
    const memchrBase = readCatalogContract(join(ROOT, "catalog/core/memchr@0.0.0/x86_64")) as {
      abi: { params: unknown[]; returns: unknown[] };
    };
    const rsiContract = structuredClone(memchrBase);
    rsiContract.abi.params = [
      { reg: "rsi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 1000 },
    ];
    rsiContract.abi.returns = [
      { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 1000 },
    ];
    const rsiSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      }),
      JSON.stringify(rsiContract),
    );
    assert.equal(rsiSpecRes.ok, true);
    if (rsiSpecRes.ok) {
      assert.equal(rsiSpecRes.spec.params[0]?.abiReg, "rsi");
      assert.equal(rsiSpecRes.spec.returns[0]?.abiReg, "rax");
      // `mov rax, rdi; ret` returns rdi, NOT rsi -> must REFUTE against contract declaring x in rsi!
      const emWrong = emitX64ProofVcs(movRaxRdiRet, rsiSpecRes.spec, null);
      assert.equal(emWrong.ok, true);
      if (emWrong.ok && hasZ3) {
        let refuted = false;
        for (const vc of emWrong.vcs) {
          if (vc.kind !== "proof") continue;
          const r = runSmt2("z3", vc.smt2, 5000);
          if (r.status === "sat") refuted = true;
        }
        assert.equal(refuted, true, "mov rax, rdi; ret must be REFUTED when contract binds param x to rsi");
      }
      // `mov rax, rsi; ret` returns rsi -> must PROVE against contract declaring x in rsi!
      const emRight = emitX64ProofVcs(movRaxRsiRet, rsiSpecRes.spec, null);
      assert.equal(emRight.ok, true);
      if (emRight.ok && hasZ3) {
        for (const vc of emRight.vcs) {
          const r = runSmt2("z3", vc.smt2, 5000);
          assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", vc.name);
        }
      }
      // Conflicting hint (`reg_bindings: { x: "rdi" }`) against contract (`rsi`) must fail closed
      const conflictHint = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "rdi" },
        }),
        rsiSpecRes.spec,
      );
      assert.equal(conflictHint.ok, false);
      if (!conflictHint.ok) assert.equal(conflictHint.code, "hints-contract-mismatch");
    }

    // Subregister mismatch against contract (`ah` replacing 8-bit contract return `al` in `rax`, or `ah` for 8-bit param `al`)
    // must fail closed in BOTH parseProofHints and emitX64ProofVcs!
    const u8Contract = structuredClone(memchrBase);
    u8Contract.abi.params = [
      { reg: "rsi", name: "x", kind: "int", width: 8, signed: false, min: 0, max: 255 },
    ];
    u8Contract.abi.returns = [
      { reg: "rax", name: "out", kind: "int", width: 8, signed: false, min: 0, max: 255 },
    ];
    const u8SpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      }),
      JSON.stringify(u8Contract),
    );
    assert.equal(u8SpecRes.ok, true);
    if (u8SpecRes.ok) {
      const ahRetHint = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          ret_bindings: { out: "ah" },
        }),
        u8SpecRes.spec,
      );
      assert.equal(ahRetHint.ok, false);
      if (!ahRetHint.ok) assert.equal(ahRetHint.code, "hints-contract-mismatch");

      // Programmatic emitX64ProofVcs must also refuse `ah` for an 8-bit contract return in `rax` (`al`)
      const emAhRet = emitX64ProofVcs([0x88, 0xfc, 0xc3], u8SpecRes.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        regBindings: [],
        retBindings: [{ result: "out", loc: "ah" }],
        invariants: [],
      });
      assert.equal(emAhRet.ok, false);
      if (!emAhRet.ok) assert.equal(emAhRet.code, "prove-contract-reg-conflict");

      // Exact matching subregister (`sil` / `al`) is accepted
      const exactSubHint = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "sil" },
          ret_bindings: { out: "al" },
        }),
        u8SpecRes.spec,
      );
      assert.equal(exactSubHint.ok, true);
    }

    // Standalone specs (no --contract) must ALSO enforce exact register width / sort matching in both
    // parseProofHints and emitX64ProofVcs, refusing false proofs and ill-sorted SMT2 before solver invocation.
    const u64IdSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      }),
      null,
    );
    assert.equal(u64IdSpecRes.ok, true);
    if (u64IdSpecRes.ok) {
      // Repro 1: u64 identity with 8-bit hints {x: 'dil'}, {out: 'al'} on `40 88 f8 c3` (mov al, dil; ret)
      const dilAlHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "dil" },
          ret_bindings: { out: "al" },
        }),
        u64IdSpecRes.spec,
      );
      assert.equal(dilAlHints.ok, false);
      if (!dilAlHints.ok) assert.equal(dilAlHints.code, "hints-reg-sort-mismatch");

      const emDilAl = emitX64ProofVcs([0x40, 0x88, 0xf8, 0xc3], u64IdSpecRes.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        regBindings: [{ param: "x", reg: "dil" }],
        retBindings: [{ result: "out", loc: "al" }],
        invariants: [],
      });
      assert.equal(emDilAl.ok, false);
      if (!emDilAl.ok) assert.equal(emDilAl.code, "prove-invalid-bindings");

      // Repro 2: u64 identity with 32-bit hints {x: 'edi'}, {out: 'eax'} on `89 f8 c3` (mov eax, edi; ret)
      const ediEaxHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "edi" },
          ret_bindings: { out: "eax" },
        }),
        u64IdSpecRes.spec,
      );
      assert.equal(ediEaxHints.ok, false);
      if (!ediEaxHints.ok) assert.equal(ediEaxHints.code, "hints-reg-sort-mismatch");

      const emEdiEax = emitX64ProofVcs([0x89, 0xf8, 0xc3], u64IdSpecRes.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        regBindings: [{ param: "x", reg: "edi" }],
        retBindings: [{ result: "out", loc: "eax" }],
        invariants: [],
      });
      assert.equal(emEdiEax.ok, false);
      if (!emEdiEax.ok) assert.equal(emEdiEax.code, "prove-invalid-bindings");

      // u64 return bound to a flag (`zf`) must fail closed
      const flagForU64 = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          ret_bindings: { out: "zf" },
        }),
        u64IdSpecRes.spec,
      );
      assert.equal(flagForU64.ok, false);
      if (!flagForU64.ok) assert.equal(flagForU64.code, "hints-reg-sort-mismatch");
    }

    // Repro 3: standalone ptr / u64 used in add bound to 'dil' must fail closed in validation (no ill-sorted SMT2)
    const ptrAddSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
          { name: "n", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "out" }, b: { op: "add", a: { op: "param", name: "p" }, b: { op: "param", name: "n" } } },
        ],
      }),
      null,
    );
    assert.equal(ptrAddSpecRes.ok, true);
    if (ptrAddSpecRes.ok) {
      const ptrDilHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { p: "dil", n: "rsi" },
        }),
        ptrAddSpecRes.spec,
      );
      assert.equal(ptrDilHints.ok, false);
      if (!ptrDilHints.ok) assert.equal(ptrDilHints.code, "hints-reg-sort-mismatch");

      const emPtrDil = emitX64ProofVcs(movRaxRdiRet, ptrAddSpecRes.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        regBindings: [{ param: "p", reg: "dil" }, { param: "n", reg: "rsi" }],
        retBindings: [],
        invariants: [],
      });
      assert.equal(emPtrDil.ok, false);
      if (!emPtrDil.ok) assert.equal(emPtrDil.code, "prove-invalid-bindings");
    }

    // Standalone bool return bound to a GPR (or missing explicit flag binding) and standalone u8 bound to `ah` must fail closed
    const boolRetSpecRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "b", kind: "int", sort: "u8" }],
        returns: [{ name: "ok", sort: "bool" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u8", v: 0 } } }],
      }),
      null,
    );
    assert.equal(boolRetSpecRes.ok, true);
    if (boolRetSpecRes.ok) {
      const gprForBool = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { b: "dil" },
          ret_bindings: { ok: "al" },
        }),
        boolRetSpecRes.spec,
      );
      assert.equal(gprForBool.ok, false);
      if (!gprForBool.ok) assert.equal(gprForBool.code, "hints-reg-sort-mismatch");

      const ahForU8 = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { b: "ah" },
          ret_bindings: { ok: "zf" },
        }),
        boolRetSpecRes.spec,
      );
      assert.equal(ahForU8.ok, false);
      if (!ahForU8.ok) assert.equal(ahForU8.code, "hints-reg-sort-mismatch");

      // Default ABI return (`rax`) cannot bind a `bool` return without an explicit flag ret_binding
      const emBoolNoFlag = emitX64ProofVcs([0xc3], boolRetSpecRes.spec, null);
      assert.equal(emBoolNoFlag.ok, false);
      if (!emBoolNoFlag.ok) assert.equal(emBoolNoFlag.code, "prove-invalid-bindings");
    }

    // Security Review: relative branch to offset -1 (or any out-of-slice offset) must NOT alias a return sentinel!
    if (u64IdSpecRes.ok) {
      // `48 89 f8 eb fa`: mov rax, rdi; jmp rel8(-6) -> branchTarget = 3 + 2 - 6 = -1 (outside [0, 5))
      const emJmpNeg1 = emitX64ProofVcs([0x48, 0x89, 0xf8, 0xeb, 0xfa], u64IdSpecRes.spec, null);
      assert.equal(emJmpNeg1.ok, false);
      if (!emJmpNeg1.ok) assert.equal(emJmpNeg1.code, "prove-invalid-target");

      // `48 89 f8 48 85 ff 74 f7 c3`: mov rax, rdi; test rdi, rdi; je rel8(-9) -> branchTarget = 6 + 2 - 9 = -1; ret
      const emJeNeg1 = emitX64ProofVcs([0x48, 0x89, 0xf8, 0x48, 0x85, 0xff, 0x74, 0xf7, 0xc3], u64IdSpecRes.spec, null);
      assert.equal(emJeNeg1.ok, false);
      if (!emJeNeg1.ok) assert.equal(emJeNeg1.code, "prove-invalid-target");

      // Backward out-of-slice `jmp -2` (`48 89 f8 eb f9`) and forward out-of-slice `jmp 5` (`48 89 f8 eb 00`)
      const emJmpNeg2 = emitX64ProofVcs([0x48, 0x89, 0xf8, 0xeb, 0xf9], u64IdSpecRes.spec, null);
      assert.equal(emJmpNeg2.ok, false);
      if (!emJmpNeg2.ok) assert.equal(emJmpNeg2.code, "prove-invalid-target");

      const emJmpPastEnd = emitX64ProofVcs([0x48, 0x89, 0xf8, 0xeb, 0x00], u64IdSpecRes.spec, null);
      assert.equal(emJmpPastEnd.ok, false);
      if (!emJmpPastEnd.ok) assert.equal(emJmpPastEnd.code, "prove-invalid-target");
    }

    // Security Review DoS 1: QF fold instantiation must share index subterms via SMT `let` bindings and
    // enforce the VC char budget incrementally (no O(|stepBody| * |index|) substitution blowup).
    {
      // Build a depth-6 balanced tree of `elem` (64 occurrences of `fn_0` in stepBody) and 8 distinct depth-7 index exprs:
      // naive substitution expands 8 * 64 * |arg| (> 1.1 MiB, blowing MAX_VC_CHARS), while SMT `let`-sharing stays ~83 KiB.
      let bigStep: Record<string, unknown> = {
        op: "ite",
        cond: { op: "eq", a: { op: "elem" }, b: { op: "lit", sort: "u8", v: 10 } },
        then: { op: "lit", sort: "u64", v: 1 },
        else: { op: "lit", sort: "u64", v: 0 },
      };
      for (let d = 0; d < 6; d++) {
        bigStep = { op: "add", a: bigStep, b: bigStep };
      }
      bigStep = { op: "add", a: { op: "acc" }, b: bigStep };
      let bigIdx: Record<string, unknown> = { op: "param", name: "n" };
      for (let d = 0; d < 7; d++) {
        bigIdx = { op: "add", a: bigIdx, b: bigIdx };
      }
      const foldChecks: Record<string, unknown>[] = [];
      for (let k = 0; k < 8; k++) {
        foldChecks.push({
          op: "eq",
          a: { op: "result", name: "out" },
          b: { op: "fold_at", name: "f", index: { op: "add", a: bigIdx, b: { op: "lit", sort: "u64", v: k } } },
        });
      }
      const dosFoldSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [
            { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
            { name: "n", kind: "int", sort: "u64" },
          ],
          returns: [{ name: "out", sort: "u64" }],
          folds: [
            {
              name: "f",
              elem: "u8",
              ptr: "p",
              count: "n",
              init: { op: "lit", sort: "u64", v: 0 },
              step: bigStep,
            },
          ],
          requires: [],
          ensures: foldChecks,
        }),
        null,
      );
      assert.equal(dosFoldSpec.ok, true);
      if (dosFoldSpec.ok) {
        const t0 = performance.now();
        const em = emitX64ProofVcs([0x48, 0x89, 0xf8, 0xc3], dosFoldSpec.spec, null);
        const dt = performance.now() - t0;
        assert.ok(dt < 1000, `fold VC emission took ${dt.toFixed(1)} ms (expected < 1000 ms)`);
        assert.equal(em.ok, true, "expected let-shared fold QF VC to fit cleanly within MAX_VC_CHARS");
        if (em.ok) {
          const entryVc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
          assert.ok(entryVc !== undefined);
          assert.ok(entryVc.qfSmt2 !== undefined, "expected QF weakening with let-binding to stay within VC char budget");
          assert.ok(entryVc.qfSmt2.includes("(let ((fn_0 "), "expected fold QF instantiation to share index via SMT let-binding");
          assert.ok(entryVc.qfSmt2.length <= 524_288, `qfSmt2 length ${String(entryVc.qfSmt2.length)} exceeded MAX_VC_CHARS`);
        }
      }
    }

    // Security Review DoS 2: large return lists must fail closed in O(N) via Set dedup + count cap (no O(N^2) hang).
    {
      const manyReturns: { name: string; sort: string }[] = [];
      for (let i = 0; i < 20_000; i++) {
        manyReturns.push({ name: "r" + String(i), sort: "u64" });
      }
      const hugeRetJson = JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: manyReturns,
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r0" }, b: { op: "param", name: "x" } }],
      });
      const t0 = performance.now();
      const parsed = parseAndValidateSpec(hugeRetJson, null);
      const dt = performance.now() - t0;
      assert.equal(parsed.ok, false);
      if (!parsed.ok) assert.equal(parsed.code, "spec-too-large");
      assert.ok(dt < 500, `20k-return spec validation took ${dt.toFixed(1)} ms (expected < 500 ms)`);
    }
  }
});

test("prove CLI requires verifyLeaf to pass under --profile (default zerolang-func-v2) and fails closed when z3 is missing", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-gate-"));
  const emitDir = join(tmpDir, "smt");
  try {
    const wordHex = join(FIXTURES, "0grep-is_ascii_word_byte.hex");
    const wordSpec = join(FIXTURES, "0grep-is_ascii_word_byte.spec.json");
    const wordHints = join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json");
    const lfHex = join(FIXTURES, "0grep-count_lf_scalar.hex");
    const lfSpec = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
    const lfHints = join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json");

    // 1. Default profile (zerolang-func-v2) accepts clc/stc in 0grep-is_ascii_word_byte
    const okFuncV2 = runZero([
      "--experimental=prove", "prove",
      "--hex", wordHex,
      "--spec", wordSpec,
      "--hints", wordHints,
      "--solver", "none",
    ]);
    assert.equal(okFuncV2.status, 1, okFuncV2.stdout + okFuncV2.stderr);
    const jFuncV2 = JSON.parse(okFuncV2.stdout) as { ok: boolean; verdict: string; code: string; profile: string };
    assert.equal(jFuncV2.ok, false);
    assert.equal(jFuncV2.verdict, "UNPROVED");
    assert.equal(jFuncV2.code, "prove-no-solver");
    assert.equal(jFuncV2.profile, "zerolang-func-v2");

    // 2. Explicit frozen --profile zerolang-leaf-v1 rejects clc/stc before VC emission
    const refLeafV1 = runZero([
      "--experimental=prove", "prove",
      "--hex", wordHex,
      "--spec", wordSpec,
      "--hints", wordHints,
      "--profile", "zerolang-leaf-v1",
      "--solver", "none",
    ]);
    assert.equal(refLeafV1.status, 1, refLeafV1.stdout + refLeafV1.stderr);
    const jLeafV1 = JSON.parse(refLeafV1.stdout) as {
      ok: boolean;
      verdict: string;
      code: string;
      verify_code: string;
      profile: string;
    };
    assert.equal(jLeafV1.ok, false);
    assert.equal(jLeafV1.verdict, "VERIFY_FAILED");
    assert.equal(jLeafV1.code, "prove-verify-failed");
    assert.equal(jLeafV1.verify_code, "opcode-not-allowed");
    assert.equal(jLeafV1.profile, "zerolang-leaf-v1");

    // 3. Pure leaf routine passes under explicit --profile zerolang-leaf-v1
    const okLeafV1 = runZero([
      "--experimental=prove", "prove",
      "--hex", lfHex,
      "--spec", lfSpec,
      "--hints", lfHints,
      "--profile", "zerolang-leaf-v1",
      "--solver", "none",
    ]);
    assert.equal(okLeafV1.status, 1, okLeafV1.stdout + okLeafV1.stderr);
    const jOkLeafV1 = JSON.parse(okLeafV1.stdout) as { ok: boolean; verdict: string; code: string; profile: string };
    assert.equal(jOkLeafV1.ok, false);
    assert.equal(jOkLeafV1.verdict, "UNPROVED");
    assert.equal(jOkLeafV1.code, "prove-no-solver");
    assert.equal(jOkLeafV1.profile, "zerolang-leaf-v1");

    // 4. Direction-flag ops (cld/std), syscall, and unguarded memory reads fail verifyLeaf before VC emission
    const trivialSpec = join(tmpDir, "trivial.spec.json");
    writeFileSync(
      trivialSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );
    const badCases: readonly { name: string; hex: string; expectedVerifyCode: string }[] = [
      { name: "cld", hex: "fc 48 89 f8 c3\n", expectedVerifyCode: "opcode-not-allowed" },
      { name: "std", hex: "fd 48 89 f8 c3\n", expectedVerifyCode: "opcode-not-allowed" },
      { name: "syscall", hex: "0f 05 c3\n", expectedVerifyCode: "opcode-not-allowed" },
      { name: "unguarded-load", hex: "0f b6 07 c3\n", expectedVerifyCode: "illegal-memory-access" },
    ];
    for (const bad of badCases) {
      const hexPath = join(tmpDir, `${bad.name}.hex`);
      writeFileSync(hexPath, bad.hex, "utf8");
      const res = runZero([
        "--experimental=prove", "prove",
        "--hex", hexPath,
        "--spec", trivialSpec,
        "--solver", "none",
      ]);
      assert.equal(res.status, 1, `${bad.name} should fail verifyLeaf`);
      const parsed = JSON.parse(res.stdout) as { ok: boolean; verdict: string; code: string; verify_code: string };
      assert.equal(parsed.ok, false, bad.name);
      assert.equal(parsed.verdict, "VERIFY_FAILED", bad.name);
      assert.equal(parsed.code, "prove-verify-failed", bad.name);
      assert.equal(parsed.verify_code, bad.expectedVerifyCode, bad.name);
    }

    // 5. Unknown --profile fails with usage exit 2
    const badProf = runZero([
      "--experimental=prove", "prove",
      "--hex", lfHex,
      "--spec", lfSpec,
      "--hints", lfHints,
      "--profile", "no-such-profile",
      "--solver", "none",
    ]);
    assert.equal(badProf.status, 2);

    // 6. Missing z3 solver fails closed with solver-not-found (exit 1)
    const noZ3 = runZero(
      [
        "--experimental=prove", "prove",
        "--hex", lfHex,
        "--spec", lfSpec,
        "--hints", lfHints,
        "--solver", "z3",
      ],
      { PATH: emitDir },
    );
    assert.equal(noZ3.status, 1);
    const jNoZ3 = JSON.parse(noZ3.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(jNoZ3.ok, false);
    assert.equal(jNoZ3.verdict, "ERROR");
    assert.equal(jNoZ3.code, "solver-not-found");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("soundness 3: SMT encoding refuses specs that divide or take remainder by zero", () => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  const solver = resolveSolver("z3");
  if (requireZ3 && !solver.ok) {
    assert.fail(`ZERO_REQUIRE_Z3=1 is set, but z3 is unavailable: ${solver.message}`);
  }

  // 1. `mov rax, -1; ret` must NOT prove `r == udiv(x, 0)` (SMT bvudiv(_, 0) = all-ones trap).
  {
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: { op: "udiv", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 0 } },
          },
        ],
      }),
      null,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) return;
    const bytes = [0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xc3]; // mov rax, -1; ret
    const vcsRes = emitX64ProofVcs(bytes, specRes.spec, null);
    assert.equal(vcsRes.ok, true);
    if (!vcsRes.ok) return;
    assert.equal(
      vcsRes.vcs.some((vc) => vc.kind === "proof" && vc.smt2.includes("(not (= #x0000000000000000 #x0000000000000000))")),
      true,
      "udiv by zero must conjoin a non-zero divisor obligation into the proof VC",
    );
    if (solver.ok) {
      let allProofUnsat = true;
      for (const vc of vcsRes.vcs) {
        if (vc.kind !== "proof") continue;
        const r = runSmt2(solver.solver, vc.smt2, 5000);
        if (r.status !== "unsat") allProofUnsat = false;
      }
      assert.equal(allProofUnsat, false, "spec dividing by zero must not be proved");
    }
  }

  // 2. `mov rax, rdi; ret` must NOT prove `r == urem(x, 0)` (SMT bvurem(x, 0) = x trap).
  {
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: { op: "urem", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 0 } },
          },
        ],
      }),
      null,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) return;
    const bytes = [0x48, 0x89, 0xf8, 0xc3]; // mov rax, rdi; ret
    const vcsRes = emitX64ProofVcs(bytes, specRes.spec, null);
    assert.equal(vcsRes.ok, true);
    if (!vcsRes.ok) return;
    assert.equal(
      vcsRes.vcs.some((vc) => vc.kind === "proof" && vc.smt2.includes("(not (= #x0000000000000000 #x0000000000000000))")),
      true,
      "urem by zero must conjoin a non-zero divisor obligation into the proof VC",
    );
    if (solver.ok) {
      let allProofUnsat = true;
      for (const vc of vcsRes.vcs) {
        if (vc.kind !== "proof") continue;
        const r = runSmt2(solver.solver, vc.smt2, 5000);
        if (r.status !== "unsat") allProofUnsat = false;
      }
      assert.equal(allProofUnsat, false, "spec taking remainder by zero must not be proved");
    }
  }

  // 3. `requires` containing unguarded division by zero must also be rejected by its safety VC.
  {
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "x", kind: "int", sort: "u64" },
          { name: "y", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        requires: [
          {
            op: "eq",
            a: { op: "udiv", a: { op: "param", name: "x" }, b: { op: "param", name: "y" } },
            b: { op: "lit", sort: "u64", v: 0 },
          },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      null,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) return;
    const bytes = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
    const vcsRes = emitX64ProofVcs(bytes, specRes.spec, null);
    assert.equal(vcsRes.ok, true);
    if (!vcsRes.ok) return;
    assert.equal(
      vcsRes.vcs.some((vc) => vc.kind === "proof" && vc.name.includes("requires_0_div_zero")),
      true,
      "requires with unguarded udiv must emit a div-zero safety VC",
    );
    if (solver.ok) {
      let allProofUnsat = true;
      for (const vc of vcsRes.vcs) {
        if (vc.kind !== "proof") continue;
        const r = runSmt2(solver.solver, vc.smt2, 5000);
        if (r.status !== "unsat") allProofUnsat = false;
      }
      assert.equal(allProofUnsat, false, "requires with unguarded divisor y must fail div-zero safety VC");
    }
  }

  // 4. Positive: guarded division (`ite(y == 0, 0, udiv(0, y))`) still proves cleanly!
  {
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "y", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "ite",
              cond: { op: "eq", a: { op: "param", name: "y" }, b: { op: "lit", sort: "u64", v: 0 } },
              then: { op: "lit", sort: "u64", v: 0 },
              else: { op: "udiv", a: { op: "lit", sort: "u64", v: 0 }, b: { op: "param", name: "y" } },
            },
          },
        ],
      }),
      null,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) return;
    const bytes = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
    const vcsRes = emitX64ProofVcs(bytes, specRes.spec, null);
    assert.equal(vcsRes.ok, true);
    if (!vcsRes.ok) return;
    if (solver.ok) {
      for (const vc of vcsRes.vcs) {
        const r = runSmt2(solver.solver, vc.smt2, 5000);
        assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", vc.name);
      }
    }
  }
});

test("step8: x86-64 prover lowers from IR, refuses havoc-tier instructions fail-closed, and versions proof receipts", () => {
  const simpleSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(simpleSpecRes.ok, true);
  if (!simpleSpecRes.ok) return;

  // 1. Exact-tier IR lowering metadata (`lowering: "x64-ir-v1"`, `irSchema: "zerolang-ir-x64-v1"`),
  //    including newly IR-supported exact forms (`bswap eax` twice = identity on u32, `rol`/`ror` inverse!).
  const idBytes = [0x48, 0x89, 0xf8, 0x48, 0x0f, 0xc8, 0x48, 0x0f, 0xc8, 0xc3]; // mov rax,rdi; bswap rax; bswap rax; ret
  const emitted = emitX64ProofVcs(idBytes, simpleSpecRes.spec, null);
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (!emitted.ok) return;
  assert.equal(emitted.lowering, "x64-ir-v1");
  assert.equal(emitted.irSchema, "zerolang-ir-x64-v1");
  assert.ok(emitted.vcs.length >= 2);

  // Also check `rol`/`ror` inverse (`mov rax, rdi; rol rax, 7; ror rax, 7; ret`)
  const rotBytes = [0x48, 0x89, 0xf8, 0x48, 0xc1, 0xc0, 0x07, 0x48, 0xc1, 0xc8, 0x07, 0xc3];
  const rotEmit = emitX64ProofVcs(rotBytes, simpleSpecRes.spec, null);
  assert.equal(rotEmit.ok, true, rotEmit.ok ? "" : rotEmit.message);
  if (!rotEmit.ok) return;

  const solver = resolveSolver("z3");
  if (solver.ok) {
    for (const vc of [...emitted.vcs, ...rotEmit.vcs]) {
      const r = runSmt2(solver.solver, vc.smt2, 5000);
      assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", vc.name);
    }
  }

  // 2. Havoc-tier instructions MUST be refused fail-closed by the prover (`prove-unmodeled-insn`):
  //    - SSE float `addps xmm0, xmm1; mov rax, rdi; ret`
  //    - AVX2 `vpmaddubsw ymm0, ymm1, ymm2; mov rax, rdi; ret` (multiply-add-horizontal stays havoc)
  //    - `syscall; ret`
  //    AVX2 integer forms lift exact, so `vpxor ymm0, ymm0, ymm0` below must emit and solve.
  const havocCases: { name: string; bytes: number[] }[] = [
    { name: "sse fp addps", bytes: [0x0f, 0x58, 0xc1, 0x48, 0x89, 0xf8, 0xc3] },
    { name: "avx2 vpmaddubsw", bytes: [0xc4, 0xe2, 0x75, 0x04, 0xc2, 0x48, 0x89, 0xf8, 0xc3] },
    { name: "syscall", bytes: [0x0f, 0x05, 0xc3] },
  ];
  for (const hc of havocCases) {
    const res = emitX64ProofVcs(hc.bytes, simpleSpecRes.spec, null);
    assert.equal(res.ok, false, `${hc.name} must be refused by prover`);
    if (!res.ok) {
      assert.equal(res.code, "prove-unmodeled-insn", `${hc.name} wrong error code`);
      assert.ok(res.message.includes("havoc"), `${hc.name} message should cite havoc tier: ${res.message}`);
    }
  }

  // 2b. AVX2 integer forms are exact-tier now: `vpxor ymm0, ymm0, ymm0` emits and solves.
  const avx2Exact = emitX64ProofVcs([0xc5, 0xfd, 0xef, 0xc0, 0x48, 0x89, 0xf8, 0xc3], simpleSpecRes.spec, null);
  assert.equal(avx2Exact.ok, true, avx2Exact.ok ? "" : `avx2 vpxor must lift exact: ${avx2Exact.message}`);
  if (solver.ok && avx2Exact.ok) {
    for (const vc of avx2Exact.vcs) {
      const r = runSmt2(solver.solver, vc.smt2, 5000);
      assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", `avx2 vpxor ${vc.name}`);
    }
  }

  // 3. Proof receipt schema versioning (`zerolang-proof-receipt-v2`) via CLI + validator:
  const wordHex = join(FIXTURES, "0grep-is_ascii_word_byte.hex");
  const wordSpec = join(FIXTURES, "0grep-is_ascii_word_byte.spec.json");
  const wordHints = join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json");
  const cliOut = runZero([
    "--experimental=prove",
    "prove",
    "--hex",
    wordHex,
    "--spec",
    wordSpec,
    "--hints",
    wordHints,
    "--solver",
    "none",
  ]);
  assert.equal(cliOut.status, 1, cliOut.stderr);
  const parsedReceipt = parseAndValidateProofReceipt(cliOut.stdout);
  assert.equal(parsedReceipt.ok, true, parsedReceipt.ok ? "" : parsedReceipt.message);
  if (parsedReceipt.ok) {
    assert.equal(parsedReceipt.schema, PROOF_RECEIPT_SCHEMA);
    assert.equal(parsedReceipt.legacy, false);
    assert.equal(parsedReceipt.lowering, "x64-ir-v1");
    assert.equal(parsedReceipt.irSchema, "zerolang-ir-x64-v1");
  }

  // 4. Legacy v1/unversioned receipts are distinguished; unknown versions & mismatched lowering fail closed!
  const legacyRes = parseAndValidateProofReceipt(
    JSON.stringify({ ok: true, verdict: "PROVED", vc_set_sha256: "sha256:" + "0".repeat(64) }),
  );
  assert.equal(legacyRes.ok, true);
  if (legacyRes.ok) assert.equal(legacyRes.legacy, true);

  const badVer = parseAndValidateProofReceipt(
    JSON.stringify({ schema: "zerolang-proof-receipt-v99", verdict: "PROVED", vc_set_sha256: "sha256:" + "0".repeat(64) }),
  );
  assert.equal(badVer.ok, false);
  if (!badVer.ok) assert.equal(badVer.code, "receipt-unknown-schema");

  const badIr = parseAndValidateProofReceipt(
    JSON.stringify({
      schema: PROOF_RECEIPT_SCHEMA,
      lowering: "x64-ir-v1",
      ir_schema: null,
      verdict: "PROVED",
      vc_set_sha256: "sha256:" + "0".repeat(64),
    }),
  );
  assert.equal(badIr.ok, false);
  if (!badIr.ok) assert.equal(badIr.code, "receipt-invalid");
});

test("pr666 security regression: NEG CF and OF flags match real x86-64 CPU and refute false specs that buggy lowering would prove", () => {
  // Routine A: `neg rdi; setc al; movzx eax, al; ret` -> returns 1 iff rdi != 0.
  const negCfBytes = [0x48, 0xf7, 0xdf, 0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3];
  // Routine B: `neg rdi; seto al; movzx eax, al; ret` -> returns 1 iff rdi == 0x8000000000000000.
  const negOfBytes = [0x48, 0xf7, 0xdf, 0x0f, 0x90, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3];

  // False spec (`r == 0` for all `x`): the buggy lowering (`setFlagsSub(s, 0, lhs=0, r)` and `cf = 0 != 0`)
  // made CF and OF identically false and therefore FALSELY PROVED `r == 0` for both routines!
  const falseZeroSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }),
    null,
  );
  assert.equal(falseZeroSpecRes.ok, true);
  if (!falseZeroSpecRes.ok) return;

  // True specs matching Intel SDM & real hardware:
  const trueCfSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "ite",
            cond: { op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 0 } },
            then: { op: "lit", sort: "u64", v: 0 },
            else: { op: "lit", sort: "u64", v: 1 },
          },
        },
      ],
    }),
    null,
  );
  const trueOfSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "ite",
            cond: { op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: "0x8000000000000000" } },
            then: { op: "lit", sort: "u64", v: 1 },
            else: { op: "lit", sort: "u64", v: 0 },
          },
        },
      ],
    }),
    null,
  );
  assert.equal(trueCfSpecRes.ok && trueOfSpecRes.ok, true);
  if (!trueCfSpecRes.ok || !trueOfSpecRes.ok) return;

  const badCfVcs = emitX64ProofVcs(negCfBytes, falseZeroSpecRes.spec, null);
  const badOfVcs = emitX64ProofVcs(negOfBytes, falseZeroSpecRes.spec, null);
  const goodCfVcs = emitX64ProofVcs(negCfBytes, trueCfSpecRes.spec, null);
  const goodOfVcs = emitX64ProofVcs(negOfBytes, trueOfSpecRes.spec, null);
  assert.equal(badCfVcs.ok && badOfVcs.ok && goodCfVcs.ok && goodOfVcs.ok, true);
  if (!badCfVcs.ok || !badOfVcs.ok || !goodCfVcs.ok || !goodOfVcs.ok) return;

  // Verify the emitted SMT-LIB2 directly references `s0_rdi` (never constant `0 <u 0`) in CF/OF!
  const cfProofSmt = badCfVcs.vcs.find((v) => v.kind === "proof")!.smt2;
  const ofProofSmt = badOfVcs.vcs.find((v) => v.kind === "proof")!.smt2;
  assert.ok(cfProofSmt.includes("(bvult #x0000000000000000 s0_rdi)"), "NEG CF must compare 0 <u rdi");
  assert.ok(!cfProofSmt.includes("(bvult #x0000000000000000 #x0000000000000000)"), "NEG must not compare 0 <u 0");
  assert.ok(ofProofSmt.includes("s0_rdi"), "NEG OF must depend on rdi");

  // Live Z3 check: both false specs MUST be REFUTED (`sat`), both true specs MUST be PROVED (`unsat`)!
  const solver = resolveSolver("z3");
  if (solver.ok) {
    assert.equal(runSmt2(solver.solver, cfProofSmt, 5000).status, "sat", "false NEG CF spec must be refuted (sat)");
    assert.equal(runSmt2(solver.solver, ofProofSmt, 5000).status, "sat", "false NEG OF spec must be refuted (sat)");
    for (const vc of [...goodCfVcs.vcs, ...goodOfVcs.vcs]) {
      const r = runSmt2(solver.solver, vc.smt2, 5000);
      assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", vc.name);
    }
  }

  // Real x86-64 CPU cross-check (on Linux x86-64): confirm `neg rdi` (48 f7 df) hardware flags match!
  if (process.platform === "linux" && process.arch === "x64") {
    const emptyMem = new Uint8Array(64);
    const mkRegs = (rdiLo: number, rdiHi: number) => {
      const regs = Array.from({ length: 16 }, () => u64FromLoHi(0, 0));
      regs[7] = u64FromLoHi(rdiLo, rdiHi); // rdi
      return regs;
    };
    const cases = [
      { regs: mkRegs(0, 0), flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false }, mem: emptyMem }, // 0 -> CF=0, OF=0, ZF=1, SF=0
      { regs: mkRegs(1, 0), flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false }, mem: emptyMem }, // 1 -> CF=1, OF=0, ZF=0, SF=1
      { regs: mkRegs(0, 0x80000000), flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false }, mem: emptyMem }, // INT64_MIN -> CF=1, OF=1, ZF=0, SF=1
    ];
    const outs = runBatchOnRealCpu("48 f7 df", "linear", cases);
    assert.equal(outs[0]!.flags.cf, false);
    assert.equal(outs[0]!.flags.of, false);
    assert.equal(outs[0]!.flags.zf, true);
    assert.equal(outs[1]!.flags.cf, true);
    assert.equal(outs[1]!.flags.of, false);
    assert.equal(outs[1]!.flags.sf, true);
    assert.equal(outs[2]!.flags.cf, true);
    assert.equal(outs[2]!.flags.of, true);
    assert.equal(outs[2]!.flags.sf, true);
  }
});

test("L2 scalar 0grep kernels: strlen_cstr, decode_uleb128_u32, memeq_ascii_icase, and memeq_unaligned prove natively on x64-ir-v1", () => {
  const z3Info = resolveSolver("z3");
  const hasZ3 = z3Info.ok;
  const kernels = ["strlen_cstr", "decode_uleb128_u32", "memeq_ascii_icase", "memeq_unaligned"];

  for (const name of kernels) {
    const specText = readFixture(`0grep-${name}.spec.json`);
    const casesText = readFixture(`0grep-${name}.cases.json`);
    const parsed = parseAndValidateSpec(specText, null);
    assert.equal(parsed.ok, true, `${name} spec parse failed`);
    if (!parsed.ok) continue;
    const ev = evaluateCasesJson(parsed.spec, casesText);
    assert.equal(ev.ok, true, `${name} spec-eval failed: ${ev.message}`);

    const hintsText = readFixture(`0grep-${name}.x86_64.proof.json`);
    const hRes = parseProofHints(hintsText, parsed.spec);
    assert.equal(hRes.ok, true, `${name} hints parse failed`);

    const pArgs = [
      "--experimental=prove", "prove",
      "--hex", join(FIXTURES, `0grep-${name}.hex`),
      "--spec", join(FIXTURES, `0grep-${name}.spec.json`),
      "--hints", join(FIXTURES, `0grep-${name}.x86_64.proof.json`),
      "--smt-only",
      "--solver", hasZ3 ? "z3" : "none",
      "--timeout-ms", "30000",
    ];
    const res = runZero(pArgs);
    assert.equal(res.status, hasZ3 ? 0 : 1, `${name} prove failed: ${res.stdout} ${res.stderr}`);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; schema: string; lowering: string; ir_schema: string };
    assert.equal(j.ok, hasZ3);
    assert.equal(j.verdict, hasZ3 ? "PROVED" : "UNPROVED");
    assert.equal(j.schema, PROOF_RECEIPT_SCHEMA);
    assert.equal(j.lowering, "x64-ir-v1");
    assert.equal(j.ir_schema, "zerolang-ir-x64-v1");
    const validated = parseAndValidateProofReceipt(res.stdout);
    assert.equal(validated.ok, true);
  }

  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-l2-neg-"));
    try {
      const a1Spec = JSON.parse(readFixture("0grep-memeq_unaligned.spec.json")) as { requires: unknown[] };
      a1Spec.requires = [];
      const a1Path = join(tmpDir, "memeq-a1.spec.json");
      writeFileSync(a1Path, JSON.stringify(a1Spec), "utf8");
      const a1Res = runZero([
        "--experimental=prove", "prove",
        "--hex", join(FIXTURES, "0grep-memeq_unaligned.hex"),
        "--spec", a1Path,
        "--hints", join(FIXTURES, "0grep-memeq_unaligned.x86_64.proof.json"),
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(a1Res.status, 1);
      const jA1 = JSON.parse(a1Res.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jA1.ok, false);
      assert.equal(jA1.verdict, "REFUTED");
      assert.equal(jA1.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("reduction canonicalizer: memoizes repeated self-additions and caps expansion size fail-closed", () => {
  const decls: string[] = ["(set-logic QF_BV)", "(declare-const x0 (_ BitVec 64))"];
  const asserts: string[] = [];
  for (let i = 1; i <= 40; i++) {
    decls.push(`(declare-const x${String(i)} (_ BitVec 64))`);
    asserts.push(`(assert (= x${String(i)} (bvadd x${String(i - 1)} x${String(i - 1)})))`);
  }
  const origLinear = [
    ...decls,
    ...asserts,
    "(assert (not (= (bvadd x40 #x0000000000000000) x40)))",
    "(check-sat)",
  ].join("\n");
  const t0 = performance.now();
  const rLinear = checkVcReduction(origLinear, [origLinear]);
  const dtLinear = performance.now() - t0;
  assert.equal(rLinear.ok, true, `memoized 40-step self-addition must succeed: ${JSON.stringify(rLinear)}`);
  assert.ok(dtLinear < 2000, `40-step self-addition must finish quickly (took ${String(Math.round(dtLinear))}ms)`);

  const origBase = [
    "(set-logic QF_BV)",
    "(declare-const x0 (_ BitVec 64))",
    "(assert (not (= x0 x0)))",
    "(check-sat)",
  ].join("\n");
  const partLines: string[] = ["(set-logic QF_BV)", "(declare-const x0 (_ BitVec 64))"];
  for (let i = 1; i <= 35; i++) {
    partLines.push(`(declare-const f${String(i)} (_ BitVec 64))`);
    const prev = i === 1 ? "x0" : `f${String(i - 1)}`;
    partLines.push(`(assert (= f${String(i)} (bvor ${prev} ${prev})))`);
  }
  partLines.push("(assert (not (= f35 f35)))");
  partLines.push("(check-sat)");
  const t1 = performance.now();
  const rBlowup = checkVcReduction(origBase, [partLines.join("\n")]);
  const dtBlowup = performance.now() - t1;
  assert.equal(rBlowup.ok, false, "exponential non-linear fresh-def expansion must fail closed");
  assert.ok(dtBlowup < 2000, `non-linear blowup must abort quickly (took ${String(Math.round(dtBlowup))}ms)`);

  const origCycle = [
    "(set-logic QF_BV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const b (_ BitVec 64))",
    "(assert (= a (bvadd b b)))",
    "(assert (= b (bvadd a a)))",
    "(assert (not (= a a)))",
    "(check-sat)",
  ].join("\n");
  const t2 = performance.now();
  const rCycle = checkVcReduction(origCycle, [origCycle]);
  const dtCycle = performance.now() - t2;
  assert.ok(dtCycle < 2000, `mutual linear cycle must terminate quickly (took ${String(Math.round(dtCycle))}ms)`);
  assert.equal(rCycle.ok, true);
});

test("empty pointer inputs stay in the proof domain: a routine that misbehaves only on an empty input refutes", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-empty-input-"));
  try {
    const hex = join(tmpDir, "empty-only.hex");
    writeFileSync(hex, "48 85 f6 75 0d 48 8d 44 24 f8 48 39 c7 74 06 31 c0 c3 31 c0 c3 b8 01 00 00 00 c3\n", "utf8");
    const hints = join(tmpDir, "empty-only.proof.json");
    writeFileSync(
      hints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", len: "rsi" },
        ret_bindings: { res: "rax" },
        invariants: [],
      }),
      "utf8",
    );
    const specPath = join(tmpDir, "empty-only.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: 0 } }],
        stack_bytes: 16,
      }),
      "utf8",
    );
    const res = runZero([
      "--experimental=prove", "prove", "--hex", hex, "--spec", specPath, "--hints", hints,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(res.status, 1, `an empty-input-only misbehaviour must REFUTE: ${res.stdout}`);
    assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("security regressions: aarch64 --smt-only emits an arm64-v1 receipt and x86-64 --smt-only refuses syscall and havoc-tier SIMD", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-opt3-sec-"));
  try {
    const simpleSpec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "res", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
    };
    const simpleSpecPath = join(tmpDir, "simple.spec.json");
    writeFileSync(simpleSpecPath, JSON.stringify(simpleSpec), "utf8");

    const armHex = join(tmpDir, "arm.hex");
    writeFileSync(armHex, "c0 03 5f d6\n", "utf8");
    const armRes = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", armHex, "--spec", simpleSpecPath,
      "--smt-only", "--solver", "none",
    ]);
    assert.equal(armRes.status, 1, `linux-aarch64 --smt-only --solver none emits an UNPROVED arm64-v1 receipt: ${armRes.stdout}${armRes.stderr}`);
    const armReceipt = JSON.parse(armRes.stdout) as { ok: boolean; verdict: string; code: string; profile: string; lowering: string };
    assert.equal(armReceipt.ok, false);
    assert.equal(armReceipt.verdict, "UNPROVED");
    assert.equal(armReceipt.code, "prove-no-solver");
    assert.equal(armReceipt.profile, "smt-only");
    assert.equal(armReceipt.lowering, "arm64-v1");

    const sysHex = join(tmpDir, "sys.hex");
    writeFileSync(sysHex, "0f 05 c3\n", "utf8");
    const sysRes = runZero([
      "--experimental=prove", "prove",
      "--hex", sysHex, "--spec", simpleSpecPath,
      "--smt-only", "--solver", "none",
    ]);
    assert.equal(sysRes.status, 1, `syscall under --smt-only must be refused: ${sysRes.stdout}`);
    assert.equal((JSON.parse(sysRes.stdout) as { code: string }).code, "prove-verify-failed");

    const simdHex = join(tmpDir, "addps.hex");
    writeFileSync(simdHex, "0f 58 c1 48 89 f8 c3\n", "utf8"); // addps xmm0, xmm1; mov rax, rdi; ret
    const simdRes = runZero([
      "--experimental=prove", "prove",
      "--hex", simdHex, "--spec", simpleSpecPath,
      "--smt-only", "--solver", "none",
    ]);
    assert.equal(simdRes.status, 1, `havoc-tier SSE FP addps under --smt-only must be refused: ${simdRes.stdout}`);
    assert.equal((JSON.parse(simdRes.stdout) as { code: string }).code, "prove-unmodeled-insn");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("smt-only stack discipline: unbalanced rsp or overwritten return address at ret refutes, balanced frame proves", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-smt-stack-"));
  try {
    const specPath = join(tmpDir, "id.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
        stack_bytes: 16,
      }),
      "utf8",
    );

    // 1. Unbalanced stack at ret (`sub rsp, 8; mov rax, rdi; ret`) must REFUTE.
    const unbalSubHex = join(tmpDir, "unbal-sub.hex");
    writeFileSync(unbalSubHex, "48 83 ec 08 48 89 f8 c3\n", "utf8");
    const unbalSubRes = runZero([
      "--experimental=prove", "prove",
      "--hex", unbalSubHex, "--spec", specPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(unbalSubRes.status, 1, `unbalanced sub rsp must REFUTE under --smt-only: ${unbalSubRes.stdout}`);
    assert.equal((JSON.parse(unbalSubRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // 2. Unbalanced push without matching pop (`push rbx; mov rax, rdi; ret`) must REFUTE.
    const unbalPushHex = join(tmpDir, "unbal-push.hex");
    writeFileSync(unbalPushHex, "53 48 89 f8 c3\n", "utf8");
    const unbalPushRes = runZero([
      "--experimental=prove", "prove",
      "--hex", unbalPushHex, "--spec", specPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(unbalPushRes.status, 1, `unbalanced push must REFUTE under --smt-only: ${unbalPushRes.stdout}`);
    assert.equal((JSON.parse(unbalPushRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // 3. Overwriting the caller's return address at `[rsp]` (`mov byte [rsp], 0; mov rax, rdi; ret`) must REFUTE.
    const clobberRaHex = join(tmpDir, "clobber-ra.hex");
    writeFileSync(clobberRaHex, "c6 04 24 00 48 89 f8 c3\n", "utf8");
    const clobberRaRes = runZero([
      "--experimental=prove", "prove",
      "--hex", clobberRaHex, "--spec", specPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(clobberRaRes.status, 1, `overwritten return address at [rsp] must REFUTE under --smt-only: ${clobberRaRes.stdout}`);
    assert.equal((JSON.parse(clobberRaRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // 4. Positive control: balanced stack frame preserving `[rsp]` (`sub rsp, 8; mov [rsp], rdi; mov rax, [rsp]; add rsp, 8; ret`) PROVES.
    const balancedHex = join(tmpDir, "balanced.hex");
    writeFileSync(balancedHex, "48 83 ec 08 48 89 3c 24 48 8b 04 24 48 83 c4 08 c3\n", "utf8");
    const balancedRes = runZero([
      "--experimental=prove", "prove",
      "--hex", balancedHex, "--spec", specPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(balancedRes.status, 0, `balanced stack frame must PROVE under --smt-only: ${balancedRes.stdout}${balancedRes.stderr}`);
    assert.equal((JSON.parse(balancedRes.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("smt-only per-load span bounds: 1-byte overread and undeclared load refute fail-closed, in-bounds read proves", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-smt-bounds-"));
  try {
    const spanSpecPath = join(tmpDir, "span.spec.json");
    writeFileSync(
      spanSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "res", sort: "u64" }],
        requires: [
          { op: "ule", a: { op: "lit", sort: "u64", v: 1 }, b: { op: "param", name: "len" } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 100 } },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );

    // 1. 1-byte overread past `[p, p + len)`: `movzx eax, byte ptr [rdi + rsi]; xor eax, eax; ret` -> REFUTED
    const overreadHex = join(tmpDir, "overread.hex");
    writeFileSync(overreadHex, "0f b6 04 37 31 c0 c3\n", "utf8");
    const overreadRes = runZero([
      "--experimental=prove", "prove",
      "--hex", overreadHex, "--spec", spanSpecPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(overreadRes.status, 1, `1-byte overread must REFUTE under --smt-only: ${overreadRes.stdout}`);
    assert.equal((JSON.parse(overreadRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // 2. 1-byte overread past `fixed_span: 5`: `movzx eax, byte ptr [rdi + 5]; xor eax, eax; ret` -> REFUTED
    const fixedSpecPath = join(tmpDir, "fixed.spec.json");
    writeFileSync(
      fixedSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 5 }],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );
    const fixedOverHex = join(tmpDir, "fixed-over.hex");
    writeFileSync(fixedOverHex, "0f b6 47 05 31 c0 c3\n", "utf8");
    const fixedOverRes = runZero([
      "--experimental=prove", "prove",
      "--hex", fixedOverHex, "--spec", fixedSpecPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(fixedOverRes.status, 1, `fixed_span overread must REFUTE under --smt-only: ${fixedOverRes.stdout}`);
    assert.equal((JSON.parse(fixedOverRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // 3. Load with zero declared pointer spans and stack_bytes === 0: `movzx eax, byte ptr [rdi]; xor eax, eax; ret` -> REFUTED
    const noSpanSpecPath = join(tmpDir, "nospan.spec.json");
    writeFileSync(
      noSpanSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
      "utf8",
    );
    const rawLoadHex = join(tmpDir, "raw-load.hex");
    writeFileSync(rawLoadHex, "0f b6 07 31 c0 c3\n", "utf8");
    const rawLoadRes = runZero([
      "--experimental=prove", "prove",
      "--hex", rawLoadHex, "--spec", noSpanSpecPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rawLoadRes.status, 1, `undeclared load must REFUTE under --smt-only: ${rawLoadRes.stdout}`);
    assert.equal((JSON.parse(rawLoadRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // 4. Positive control: in-bounds last byte `movzx eax, byte ptr [rdi + rsi - 1]; xor eax, eax; ret` -> PROVED
    const inBoundsHex = join(tmpDir, "inbounds.hex");
    writeFileSync(inBoundsHex, "0f b6 44 37 ff 31 c0 c3\n", "utf8");
    const inBoundsRes = runZero([
      "--experimental=prove", "prove",
      "--hex", inBoundsHex, "--spec", spanSpecPath,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(inBoundsRes.status, 0, `in-bounds read must PROVE under --smt-only: ${inBoundsRes.stdout}${inBoundsRes.stderr}`);
    assert.equal((JSON.parse(inBoundsRes.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("security regression: --smt-only refuses 0x67 address-size override prefixes fail-closed", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-smt-addr32-"));
  try {
    // `67 48 8d 04 25 00 00 00 80 c3` = `addr32 lea rax, [0x80000000]; ret`.
    // Hardware computes 32-bit effective address 0x80000000 and zero-extends to 0x0000000080000000.
    // A spec asserting the sign-extended 0xffffffff80000000 (0 - 2^31 mod 2^64) is FALSE on hardware
    // and must NEVER prove under `--smt-only` or direct `emitX64ProofVcs`.
    const falseSignExtSpec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "res", sort: "u64" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "res" },
          b: { op: "sub", a: { op: "lit", sort: "u64", v: 0 }, b: { op: "lit", sort: "u64", v: 2147483648 } },
        },
      ],
    };
    const specPath = join(tmpDir, "signext.spec.json");
    writeFileSync(specPath, JSON.stringify(falseSignExtSpec), "utf8");

    const addr32DispHex = join(tmpDir, "addr32-disp.hex");
    writeFileSync(addr32DispHex, "67 48 8d 04 25 00 00 00 80 c3\n", "utf8");

    const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
    const solverArgs = hasZ3 ? ["--solver", "z3", "--timeout-ms", "15000"] : ["--solver", "none"];
    const dispRes = runZero([
      "--experimental=prove", "prove",
      "--hex", addr32DispHex, "--spec", specPath,
      "--smt-only", ...solverArgs,
    ]);
    assert.equal(dispRes.status, 1, `addr32 displacement-only LEA under --smt-only must be refused: ${dispRes.stdout}`);
    const dispJson = JSON.parse(dispRes.stdout) as { verdict: string; code: string; verify_code?: string };
    assert.equal(dispJson.verdict, "VERIFY_FAILED");
    assert.equal(dispJson.code, "prove-verify-failed");
    assert.equal(dispJson.verify_code, "opcode-not-allowed");

    // Register-base addr32 LEA (`67 8d 50 bf c3` = `addr32 lea edx, [eax-0x41]; ret`) must also be refused.
    const addr32RegHex = join(tmpDir, "addr32-reg.hex");
    writeFileSync(addr32RegHex, "67 8d 50 bf c3\n", "utf8");
    const regRes = runZero([
      "--experimental=prove", "prove",
      "--hex", addr32RegHex, "--spec", specPath,
      "--smt-only", "--solver", "none",
    ]);
    assert.equal(regRes.status, 1, `addr32 register LEA under --smt-only must be refused: ${regRes.stdout}`);
    const regJson = JSON.parse(regRes.stdout) as { verdict: string; code: string; verify_code?: string };
    assert.equal(regJson.verdict, "VERIFY_FAILED");
    assert.equal(regJson.code, "prove-verify-failed");
    assert.equal(regJson.verify_code, "opcode-not-allowed");

    // Direct `emitX64ProofVcs` must also fail closed on addr32 instructions.
    const parsedSpec = parseAndValidateSpec(JSON.stringify(falseSignExtSpec), null);
    assert.equal(parsedSpec.ok, true);
    if (parsedSpec.ok) {
      const em = emitX64ProofVcs(
        [0x67, 0x48, 0x8d, 0x04, 0x25, 0x00, 0x00, 0x00, 0x80, 0xc3],
        parsedSpec.spec,
        null,
      );
      assert.equal(em.ok, false, "emitX64ProofVcs must fail closed on 0x67 address-size override");
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
