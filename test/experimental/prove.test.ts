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
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  MAX_CUTPOINTS,
  buildCalleeScalarBoundObligations,
  checkVcReduction,
  computeCutpointSccs,
  emitCalleeSummaryEntailmentVcs,
  emitX64ProofVcs,
  evaluateCasesJson,
  formatSpecInfix,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  runSmt2,
  u65Zero,
  type RoutineSpec,
  type SpecExpr,
} from "../../src/experimental/prove/index.ts";
import { ROOT, cli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

function runZero(args: readonly string[], env: Record<string, string> = {}, timeoutMs = 30_000): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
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
  const memchrContract = readFileSync(join(ROOT, "catalog/core/memchr@0.0.0/contract.json"), "utf8");
  const memchrParsed = parseAndValidateSpec(readFixture("core-memchr.spec.json"), memchrContract);
  assert.equal(memchrParsed.ok, true, memchrParsed.ok ? "" : memchrParsed.message);
  if (memchrParsed.ok) {
    assert.equal(memchrParsed.spec.contractId, "core/memchr");
    assert.equal(memchrParsed.spec.redZoneBytes, 128);
    const rep = evaluateCasesJson(memchrParsed.spec, readFixture("core-memchr.cases.json"));
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.equal(rep.passed, 3);
  }

  const fnvContract = readFileSync(join(ROOT, "catalog/core/fnv1a_64@0.0.0/contract.json"), "utf8");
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
  const sysContract = readFileSync(join(ROOT, "catalog/sys/read@0.0.0/contract.json"), "utf8");
  const r5 = parseAndValidateSpec(JSON.stringify({ schema: "zerolang-spec-v1", requires: [], ensures: [{ op: "lit", sort: "bool", v: true }] }), sysContract);
  assert.equal(r5.ok, false);
  if (!r5.ok) assert.equal(r5.code, "spec-unsupported-syscall");

  // Non-empty requires with --contract refused
  const memchrContract = readFileSync(join(ROOT, "catalog/core/memchr@0.0.0/contract.json"), "utf8");
  const r6 = parseAndValidateSpec(
    JSON.stringify({ schema: "zerolang-spec-v1", requires: [{ op: "lit", sort: "bool", v: true }], ensures: [{ op: "lit", sort: "bool", v: true }] }),
    memchrContract,
  );
  assert.equal(r6.ok, false);
  if (!r6.ok) assert.equal(r6.code, "spec-requires-with-contract");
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

test("CLI opt-in isolation and end-to-end spec-check, spec-fmt, spec-eval commands", () => {
  // CLI opt-in isolation and end-to-end spec-check, spec-fmt, spec-eval commands
  const specPath = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
  const casesPath = join(FIXTURES, "0grep-count_lf_scalar.cases.json");

  // Without opt-in: unknown command (exit 2)
  const noOpt = runZero(["spec-check", "--spec", specPath]);
  assert.equal(noOpt.status, 2);
  assert.match(noOpt.stderr, /unknown-command/);

  // With --experimental=prove: spec-check
  const chk = runZero(["--experimental=prove", "spec-check", "--spec", specPath]);
  assert.equal(chk.status, 0, chk.stderr);
  const chkJson = JSON.parse(chk.stdout) as { ok: boolean; experimental: string; folds: number };
  assert.equal(chkJson.ok, true);
  assert.equal(chkJson.experimental, "prove");
  assert.equal(chkJson.folds, 1);

  // With --experimental=prove: spec-fmt
  const fmt = runZero(["--experimental=prove", "spec-fmt", "--spec", specPath]);
  assert.equal(fmt.status, 0, fmt.stderr);
  assert.match(fmt.stdout, /fold lf_count/);

  // With ZERO_EXPERIMENTAL=prove: spec-eval
  const ev = runZero(["spec-eval", "--spec", specPath, "--cases", casesPath], { ZERO_EXPERIMENTAL: "prove" });
  assert.equal(ev.status, 0, ev.stderr);
  const evJson = JSON.parse(ev.stdout) as { ok: boolean; experimental: string; passed: number };
  assert.equal(evJson.ok, true);
  assert.equal(evJson.experimental, "prove");
  assert.equal(evJson.passed, 5);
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
  // 1. Arithmetic span_bytes from catalog/core/sort_u64@0.0.0/contract.json: mul(param(count), 8)
  const sortContract = readFileSync(join(ROOT, "catalog/core/sort_u64@0.0.0/contract.json"), "utf8");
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

  // 4. memory.disjoint_pairs enforced on catalog/core/memcpy@0.0.0/contract.json
  const memcpyContract = readFileSync(join(ROOT, "catalog/core/memcpy@0.0.0/contract.json"), "utf8");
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
    assert.equal(emitA.status, 0, emitA.stderr);
    const repA = JSON.parse(emitA.stdout) as { ok: boolean; verdict: string; vc_set_sha256: string; vcs: { name: string }[] };
    assert.equal(repA.ok, true);
    assert.equal(repA.verdict, "EMITTED");
    assert.ok(repA.vcs.length >= 2);
    assert.ok(readFileSync(join(tmpDir, "vc_non_vacuity.smt2"), "utf8").includes("(check-sat)"));

    const emitB = runZero(
      ["--experimental=prove", "prove", "--hex", wordHex, "--spec", wordSpec, "--hints", wordHints, "--solver", "none"],
    );
    assert.equal(emitB.status, 0, emitB.stderr);
    const repB = JSON.parse(emitB.stdout) as { vc_set_sha256: string };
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

      // 3c. catalog/core/memchr@0.0.0 (contract-imported + forall invariant + ranking) -> PROVED
      const pMemchr = runZero([
        "--experimental=prove", "prove",
        "--hex", join(ROOT, "catalog/core/memchr@0.0.0/x86_64/code.hex"),
        "--spec", join(FIXTURES, "core-memchr.spec.json"),
        "--contract", join(ROOT, "catalog/core/memchr@0.0.0/contract.json"),
        "--hints", join(FIXTURES, "core-memchr.x86_64.proof.json"),
        "--solver", "z3",
        "--timeout-ms", "30000",
      ], {}, 90_000);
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
    const memchrBase = JSON.parse(readFileSync(join(ROOT, "catalog/core/memchr@0.0.0/contract.json"), "utf8")) as {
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

      const cProve = runZero(["--experimental=prove", "prove", "--hex", hexFile, "--spec", specFile, "--contract", pContractFile, "--emit-only"]);
      assert.equal(cProve.status, 1);
      assert.equal(JSON.parse(cProve.stdout).code, "contract-invalid");

      const rProve = runZero(["--experimental=prove", "prove", "--hex", hexFile, "--spec", specFile, "--contract", rContractFile, "--emit-only"]);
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

    // (2) 7th parameter without explicit reg binding must fail closed (no silent fallback to rdi)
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
      const em = emitX64ProofVcs(movRaxRdiRet, sevenParamSpecRes.spec, null);
      assert.equal(em.ok, false);
      if (!em.ok) assert.equal(em.code, "prove-abi-overflow");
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
    const memchrBase = JSON.parse(readFileSync(join(ROOT, "catalog/core/memchr@0.0.0/contract.json"), "utf8")) as {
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
          assert.ok(entryVc.qfParts !== undefined && entryVc.qfParts.length > 0, "expected QF weakening with let-binding to stay within VC char budget");
          const qf0 = entryVc.qfParts[0] as string;
          assert.ok(qf0.includes("(let ((fn_0 "), "expected fold QF instantiation to share index via SMT let-binding");
          assert.ok(qf0.length <= 524_288, `qfParts[0] length ${String(qf0.length)} exceeded MAX_VC_CHARS`);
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

test("L2 scalar 0grep kernels: strlen_cstr, decode_uleb128_u32, memeq_ascii_icase, and memeq_unaligned prove natively", () => {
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
      "--timeout-ms", "15000",
    ];
    const res = runZero(pArgs);
    assert.equal(res.status, 0, `${name} prove failed: ${res.stdout} ${res.stderr}`);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, hasZ3 ? "PROVED" : "EMITTED");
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

test("L2 AVX-512 0grep kernels: count_lf, find_lf, find_byte, has_nul, and has_nul_256b prove natively", () => {
  const z3Info = resolveSolver("z3");
  const hasZ3 = z3Info.ok;
  const pairs: { k: string; sp: string; extra: string[] }[] = [
    { k: "count_lf_avx512", sp: "0grep-count_lf_avx512.spec.json", extra: [] },
    { k: "find_lf_avx512", sp: "0grep-find_lf_avx512.spec.json", extra: [] },
    { k: "find_byte_avx512", sp: "0grep-find_byte_avx512-abi.spec.json", extra: [] },
    { k: "has_nul_avx512", sp: "0grep-has_nul_avx512-abi.spec.json", extra: [] },
    { k: "has_nul_256b_avx512", sp: "0grep-has_nul_256b_avx512.spec.json", extra: ["--fragment-exit", "0xa5"] },
  ];

  for (const { k, sp, extra } of pairs) {
    const res = runZero([
      "--experimental=prove", "prove",
      "--hex", join(FIXTURES, `0grep-${k}.hex`),
      "--spec", join(FIXTURES, sp),
      "--hints", join(FIXTURES, `0grep-${k}.x86_64.proof.json`),
      "--smt-only",
      ...extra,
      "--solver", hasZ3 ? "z3" : "none",
      "--timeout-ms", "60000",
    ], {}, 240_000);
    assert.equal(res.status, 0, `${k} prove failed: ${res.stdout} ${res.stderr}`);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, hasZ3 ? "PROVED" : "EMITTED");
  }

  // Negative check: mutating `cmp byte [rdi], 0x0a` -> `0x0b` in find_lf_avx512 must REFUTE
  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-l2-avx512-neg-"));
    try {
      const mutHex = join(tmpDir, "find_lf_avx512_mut.hex");
      const orig = readFixture("0grep-find_lf_avx512.hex");
      writeFileSync(mutHex, orig.replace("80 3f 0a", "80 3f 0b"), "utf8");
      const mutRes = runZero([
        "--experimental=prove", "prove",
        "--hex", mutHex,
        "--spec", join(FIXTURES, "0grep-find_lf_avx512.spec.json"),
        "--hints", join(FIXTURES, "0grep-find_lf_avx512.x86_64.proof.json"),
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(mutRes.status, 1);
      const jMut = JSON.parse(mutRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jMut.ok, false);
      assert.equal(jMut.verdict, "REFUTED");
      assert.equal(jMut.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("L2 SSE2 0grep kernels: find_lf_sse2 and zstd_wildcopy_overlap prove natively", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  const kernels: readonly { name: string; spec: string; extra: string[] }[] = [
    { name: "find_lf_sse2", spec: "0grep-find_lf_sse2-abi.spec.json", extra: [] },
    { name: "zstd_wildcopy_overlap", spec: "0grep-zstd_wildcopy_overlap.spec.json", extra: ["--fragment-exit", "-0x2ac23"] },
  ];
  for (const k of kernels) {
    const args = [
      "--experimental=prove", "prove",
      "--hex", join(FIXTURES, `0grep-${k.name}.hex`),
      "--spec", join(FIXTURES, k.spec),
      "--hints", join(FIXTURES, `0grep-${k.name}.x86_64.proof.json`),
      "--smt-only",
      ...k.extra,
    ];
    if (hasZ3) {
      args.push("--solver", "z3", "--timeout-ms", "60000");
    } else {
      args.push("--solver", "none");
    }
    const res = runZero(args, {}, 480_000);
    assert.equal(res.status, 0, `${k.name}: ${res.stdout} ${res.stderr}`);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { name: string; status?: string }[] };
    assert.equal(parsed.ok, true, `${k.name}: expected ok=true`);
    assert.equal(parsed.verdict, hasZ3 ? "PROVED" : "EMITTED", `${k.name}: unexpected verdict`);
    assert.ok(parsed.vcs.length >= 2, `${k.name}: expected VCs`);
  }

  // Negative check: mutating `mov ecx, 0x0a0a0a0a` -> `0x0b0b0b0b` in find_lf_sse2 must REFUTE
  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-l2-sse2-neg-"));
    try {
      const mutHex = join(tmpDir, "find_lf_sse2_mut.hex");
      const orig = readFixture("0grep-find_lf_sse2.hex");
      writeFileSync(mutHex, orig.replace("b9 0a 0a 0a 0a", "b9 0b 0b 0b 0b"), "utf8");
      const mutRes = runZero([
        "--experimental=prove", "prove",
        "--hex", mutHex,
        "--spec", join(FIXTURES, "0grep-find_lf_sse2-abi.spec.json"),
        "--hints", join(FIXTURES, "0grep-find_lf_sse2.x86_64.proof.json"),
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ], {}, 60_000);
      assert.equal(mutRes.status, 1);
      const jMut = JSON.parse(mutRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jMut.ok, false);
      assert.equal(jMut.verdict, "REFUTED");
      assert.equal(jMut.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("L2 calls, division, and AVX2 horizontal reductions: count_lf_sse2 and count_lf_avx2 prove natively", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  const linkedHex = join(FIXTURES, "0grep-count_lf_linked.hex");
  const scalarCallee = `-0x120:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json")}`;
  const sse2TailCallee = `-0x11a50:${join(FIXTURES, "0grep-count_lf_sse2.hex")}:${join(FIXTURES, "0grep-count_lf_sse2.spec.json")}:${join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json")}|${scalarCallee}`;
  const kernels: readonly { name: string; spec: string; offset: string; length: string; extra: string[] }[] = [
    { name: "count_lf_sse2", spec: "0grep-count_lf_sse2.spec.json", offset: "0x120", length: "113", extra: ["--callee", scalarCallee] },
    { name: "count_lf_avx2", spec: "0grep-count_lf_avx2.spec.json", offset: "0x11b70", length: "186", extra: ["--callee-tail", sse2TailCallee] },
  ];
  for (const k of kernels) {
    const args = [
      "--experimental=prove", "prove",
      "--hex", linkedHex,
      "--offset", k.offset,
      "--length", k.length,
      "--spec", join(FIXTURES, k.spec),
      "--hints", join(FIXTURES, `0grep-${k.name}.x86_64.proof.json`),
      "--smt-only",
      ...k.extra,
    ];
    if (hasZ3) {
      args.push("--solver", "z3", "--timeout-ms", "60000");
    } else {
      args.push("--solver", "none");
    }
    const res = runZero(args, {}, 480_000);
    assert.equal(res.status, 0, `${k.name}: ${res.stdout} ${res.stderr}`);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { name: string; status?: string }[] };
    assert.equal(parsed.ok, true, `${k.name}: expected ok=true`);
    assert.equal(parsed.verdict, hasZ3 ? "PROVED" : "EMITTED", `${k.name}: unexpected verdict`);
    assert.ok(parsed.vcs.length >= 2, `${k.name}: expected VCs`);
  }

  // Negative check: mutating `mov ecx, 255` -> `mov ecx, 0` (b9 00 00 00 00) in count_lf_sse2 must REFUTE on div-by-zero safety
  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-l2-c4-neg-"));
    try {
      const mutHex = join(tmpDir, "count_lf_linked_mut.hex");
      const orig = readFixture("0grep-count_lf_linked.hex");
      writeFileSync(mutHex, orig.replace("b9 ff 00 00 00", "b9 00 00 00 00"), "utf8");
      const mutRes = runZero([
        "--experimental=prove", "prove",
        "--hex", mutHex,
        "--offset", "0x120",
        "--length", "113",
        "--spec", join(FIXTURES, "0grep-count_lf_sse2.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json"),
        "--smt-only",
        "--callee", scalarCallee,
        "--solver", "z3",
        "--timeout-ms", "15000",
      ], {}, 60_000);
      assert.equal(mutRes.status, 1);
      const jMut = JSON.parse(mutRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jMut.ok, false);
      assert.equal(jMut.verdict, "REFUTED");
      assert.equal(jMut.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("L2 prefilter 0grep kernels: slim_teddy_4b_avx512, single_lit_prefilter_avx512, single_lit_icase_prefilter_avx2 (18/18)", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  const kernels = [
    {
      name: "slim_teddy_4b_avx512",
      hex: "0grep-slim_teddy_4b_avx512.hex",
      spec: "0grep-slim_teddy_4b_avx512.spec.json",
      hints: "0grep-slim_teddy_4b_avx512.x86_64.proof.json",
      extra: ["--fragment-exit", "0x109", "--fragment-exit", "-0x249e1"],
    },
    {
      name: "single_lit_prefilter_avx512",
      hex: "0grep-single_lit_prefilter_avx512.hex",
      spec: "0grep-single_lit_prefilter_avx512.spec.json",
      hints: "0grep-single_lit_prefilter_avx512.x86_64.proof.json",
      extra: ["--fragment-exit", "-0x10", "--fragment-exit", "-0x231b6"],
    },
    {
      name: "single_lit_icase_prefilter_avx2",
      hex: "0grep-single_lit_icase_prefilter_avx2.hex",
      spec: "0grep-single_lit_icase_prefilter_avx2.spec.json",
      hints: "0grep-single_lit_icase_prefilter_avx2.x86_64.proof.json",
      extra: ["--fragment-exit", "0x14a", "--fragment-exit", "-0x116be", "--fragment-exit", "-0x13eee"],
    },
  ];
  for (const k of kernels) {
    const args = [
      "--experimental=prove", "prove",
      "--hex", join(FIXTURES, k.hex),
      "--spec", join(FIXTURES, k.spec),
      "--hints", join(FIXTURES, k.hints),
      "--smt-only",
      ...k.extra,
      "--timeout-ms", "60000",
    ];
    if (hasZ3) {
      args.push("--solver", "z3");
    } else {
      args.push("--solver", "none");
    }
    const res = runZero(args, {}, 180_000);
    assert.equal(res.status, 0, `${k.name}: ${res.stdout} ${res.stderr}`);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { name: string; status?: string }[] };
    assert.equal(parsed.ok, true, `${k.name}: expected ok=true`);
    assert.equal(parsed.verdict, hasZ3 ? "PROVED" : "EMITTED", `${k.name}: unexpected verdict`);
    assert.ok(parsed.vcs.length >= 2, `${k.name}: expected VCs`);
  }

  // Negative check: mutating `vpsrlw zmm0, zmm0, 4` -> `vpsrlw zmm0, zmm0, 5` in slim_teddy_4b_avx512 must REFUTE
  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-l2-c5-neg-"));
    try {
      const mutHex = join(tmpDir, "slim_teddy_mut.hex");
      const orig = readFixture("0grep-slim_teddy_4b_avx512.hex");
      writeFileSync(mutHex, orig.replace("62 f1 7d 48 71 d0 04", "62 f1 7d 48 71 d0 05"), "utf8");
      const mutRes = runZero([
        "--experimental=prove", "prove",
        "--hex", mutHex,
        "--spec", join(FIXTURES, "0grep-slim_teddy_4b_avx512.spec.json"),
        "--hints", join(FIXTURES, "0grep-slim_teddy_4b_avx512.x86_64.proof.json"),
        "--smt-only",
        "--fragment-exit", "0x109",
        "--fragment-exit", "-0x249e1",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ], {}, 60_000);
      assert.equal(mutRes.status, 1);
      const jMut = JSON.parse(mutRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(jMut.ok, false);
      assert.equal(jMut.verdict, "REFUTED");
      assert.equal(jMut.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("PR #623 Security Review regressions (findings 1-7): untrusted hints/summaries never yield a false PROVED", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-623-sec-"));
  try {
    // Finding 1 (HIGH): negated universal invariant in proof.json must NOT be weakened by `qfParts` into `false` (vacuous unsat).
    // Routine: simple loop `48 85 f6 74 06 48 ff ce eb f6 31 c0 c3` (test rsi,rsi; jz +6; dec rsi; jmp -10; xor eax,eax; ret)
    // Spec claims FALSE postcondition `out == 0xdeadbeef` with invariant `not (forall k < len. buf[k] == 0)`.
    {
      const hexP = join(tmpDir, "f1.hex");
      const specP = join(tmpDir, "f1.spec.json");
      const hintsP = join(tmpDir, "f1.proof.json");
      writeFileSync(hexP, "48 85 f6 74 05 48 ff ce eb f6 31 c0 c3\n", "utf8");
      const specObj = {
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [
          { op: "ugt", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0 } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: "0xdeadbeef" } },
        ],
      };
      const hintsObj = {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        invariants: [
          {
            label: "loop",
            offset: 0,
            ranking: { op: "reg", name: "rsi", sort: "u64" },
            expr: {
              op: "not",
              x: {
                op: "forall_u64",
                var: "k",
                lo: { op: "lit", sort: "u64", v: 0 },
                hi: { op: "param", name: "len" },
                body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "k" } }, b: { op: "lit", sort: "u8", v: 0 } },
              },
            },
          },
        ],
      };
      writeFileSync(specP, JSON.stringify(specObj), "utf8");
      writeFileSync(hintsP, JSON.stringify(hintsObj), "utf8");
      const parsedSp = parseAndValidateSpec(JSON.stringify(specObj), null);
      assert.equal(parsedSp.ok, true);
      if (parsedSp.ok) {
        const parsedH = parseProofHints(JSON.stringify(hintsObj), parsedSp.spec);
        assert.equal(parsedH.ok, true);
        if (parsedH.ok) {
          const em = emitX64ProofVcs([0x48, 0x85, 0xf6, 0x74, 0x05, 0x48, 0xff, 0xce, 0xeb, 0xf6, 0x31, 0xc0, 0xc3], parsedSp.spec, parsedH.hints);
          assert.equal(em.ok, true);
          if (em.ok) {
            const loopRet = em.vcs.find((v) => v.name.startsWith("vc_loop_0_") && v.name.endsWith("_ret"));
            assert.ok(loopRet !== undefined);
            assert.equal(loopRet.qfParts, undefined, "negated forall invariant must never produce qfParts");
          }
        }
      }
      if (hasZ3) {
        const r = runZero(["--experimental=prove", "prove", "--hex", hexP, "--spec", specP, "--hints", hintsP, "--solver", "z3"]);
        assert.equal(r.status, 1, "Finding 1: false postcondition with negated forall invariant must REFUTE");
        assert.equal((JSON.parse(r.stdout) as { verdict: string }).verdict, "REFUTED");
      }
    }

    // Finding 2: `vzeroupper` must zero upper 128..511 bits of ymm0..ymm15 / zmm0..zmm15.
    // `c5 fd 74 c0` = vpcmpeqb ymm0, ymm0, ymm0 (all 0xff)
    // `c5 f8 77`    = vzeroupper (zeros upper 16 bytes of ymm0 -> low 16 bytes 0xff, high 16 bytes 0x00)
    // `c5 fd d7 c0` = vpmovmskb eax, ymm0 (must be 0x0000ffff, NOT 0xffffffff)
    // `c3`          = ret
    if (hasZ3) {
      const hexP = join(tmpDir, "f2.hex");
      const falseSpecP = join(tmpDir, "f2-false.spec.json");
      const trueSpecP = join(tmpDir, "f2-true.spec.json");
      writeFileSync(hexP, "c5 fd 74 c0 c5 f8 77 c5 fd d7 c0 c3\n", "utf8");
      const mkSpec = (expected: string) => ({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: expected } }],
      });
      writeFileSync(falseSpecP, JSON.stringify(mkSpec("0xffffffff")), "utf8");
      writeFileSync(trueSpecP, JSON.stringify(mkSpec("0x0000ffff")), "utf8");
      const rFalse = runZero(["--experimental=prove", "prove", "--hex", hexP, "--spec", falseSpecP, "--smt-only", "--solver", "z3"]);
      assert.equal(rFalse.status, 1, "Finding 2: vzeroupper must REFUTE out == 0xffffffff");
      assert.equal((JSON.parse(rFalse.stdout) as { verdict: string }).verdict, "REFUTED");
      const rTrue = runZero(["--experimental=prove", "prove", "--hex", hexP, "--spec", trueSpecP, "--smt-only", "--solver", "z3"]);
      assert.equal(rTrue.status, 0, "Finding 2: vzeroupper must PROVE out == 0x0000ffff");
      assert.equal((JSON.parse(rTrue.stdout) as { verdict: string }).verdict, "PROVED");

      // High finding 1 (at f60631de): qword-modeled write (`vpaddq`) to ymm0 after `vzeroupper`
      // MUST NOT leave a stale zeroed-upper marker when a later byte-lane read (`vpmovmskb`) runs!
      //   c5 f8 77          vzeroupper
      //   c5 fd ef c0       vpxor ymm0, ymm0, ymm0
      //   b8 80 80 80 80    mov eax, 0x80808080
      //   c5 f9 6e c8       vmovd xmm1, eax
      //   c4 e2 7d 78 c9    vpbroadcastb ymm1, xmm1    (all 32 bytes = 0x80)
      //   c5 fd d4 c1       vpaddq ymm0, ymm0, ymm1    (qword-modeled write -> all 32 bytes = 0x80!)
      //   c5 fd d7 c0       vpmovmskb eax, ymm0        (must be 0xffffffff, NOT 0x0000ffff!)
      //   c3                ret
      const hexQ = join(tmpDir, "f2-qword.hex");
      writeFileSync(hexQ, "c5 f8 77 c5 fd ef c0 b8 80 80 80 80 c5 f9 6e c8 c4 e2 7d 78 c9 c5 fd d4 c1 c5 fd d7 c0 c3\n", "utf8");
      const qFalse = runZero(["--experimental=prove", "prove", "--hex", hexQ, "--spec", trueSpecP, "--smt-only", "--solver", "z3"]);
      assert.equal(qFalse.status, 1, "High Finding 1: vpaddq after vzeroupper must REFUTE stale upper-zero out == 0x0000ffff");
      assert.equal((JSON.parse(qFalse.stdout) as { verdict: string }).verdict, "REFUTED");
      const qTrue = runZero(["--experimental=prove", "prove", "--hex", hexQ, "--spec", falseSpecP, "--smt-only", "--solver", "z3"]);
      assert.equal(qTrue.status, 0, "High Finding 1: vpaddq after vzeroupper must PROVE out == 0xffffffff");
      assert.equal((JSON.parse(qTrue.stdout) as { verdict: string }).verdict, "PROVED");
    }

    // Finding 3: hint `stack_bytes` must NEVER widen the private stack frame exempt from `mem_unchanged_all`.
    {
      const specObj = {
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } },
        ],
      };
      const parsedSp = parseAndValidateSpec(JSON.stringify(specObj), null);
      assert.equal(parsedSp.ok, true);
      if (parsedSp.ok) {
        const hBad = parseProofHints(
          JSON.stringify({ schema: "zerolang-proof-hints-v1", target: "linux-x86_64", stack_bytes: 64, invariants: [] }),
          parsedSp.spec,
        );
        assert.equal(hBad.ok, false, "Finding 3: proof.json stack_bytes must be refused");
        // Even if constructed programmatically via ProofHints, emitX64ProofVcs must also refuse!
        const emBad = emitX64ProofVcs(
          [0x50, 0x58, 0x48, 0x89, 0xf8, 0xc3], // push rax; pop rax; mov rax, rdi; ret
          parsedSp.spec,
          { schema: "zerolang-proof-hints-v1", target: "linux-x86_64", regBindings: [], retBindings: [], stackBytes: 64, invariants: [] },
        );
        assert.equal(emBad.ok, false);
        if (!emBad.ok) assert.equal(emBad.code, "prove-hint-conflict");
      }
    }

    // Finding 4: unverified `callee_summaries` in proof.json (including contradictory ensures) MUST be refused,
    // and verified callees with contradictory ensures MUST fail non-vacuity (`VACUOUS`).
    {
      const specObj = {
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: "0xdeadbeef" } }],
      };
      const parsedSp = parseAndValidateSpec(JSON.stringify(specObj), null);
      assert.equal(parsedSp.ok, true);
      if (parsedSp.ok) {
        const hBad = parseProofHints(
          JSON.stringify({
            schema: "zerolang-proof-hints-v1",
            target: "linux-x86_64",
            callee_summaries: [{ target: "-0x10", tail_call: false, clobbers: ["rax"], requires: [], ensures: [{ op: "eq", a: { op: "lit", sort: "u64", v: 0 }, b: { op: "lit", sort: "u64", v: 1 } }] }],
            invariants: [],
          }),
          parsedSp.spec,
        );
        assert.equal(hBad.ok, false, "Finding 4: untrusted callee_summaries in proof.json must be refused");
        if (!hBad.ok) assert.equal(hBad.code, "prove-unverified-callee");

        // Programmatic contradictory verifiedCallee MUST emit `vc_callee_non_vacuity_0` which Z3 marks `unsat` (VACUOUS)!
        const emContra = emitX64ProofVcs(
          [0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3], // call -0x10; ret
          parsedSp.spec,
          null,
          {
            verifiedCallees: [
              {
                target: -0x10,
                tailCall: false,
                clobbers: ["rax"],
                requires: [],
                ensures: [{ op: "cmp", cmpOp: "eq", a: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false }, b: { op: "lit", sort: "u64", raw: "1", value: { lo: 1, hi: 0, bit64: 0 }, boolValue: false } }],
              },
            ],
          },
        );
        assert.equal(emContra.ok, true);
        if (emContra.ok) {
          const cNv = emContra.vcs.find((v) => v.name === "vc_callee_non_vacuity_0");
          assert.ok(cNv !== undefined && cNv.kind === "non_vacuity");
          if (hasZ3) {
            const rNv = spawnSync("z3", ["-in"], { input: cNv.smt2, encoding: "utf8" });
            assert.equal(rNv.stdout.trim(), "unsat", "Finding 4: contradictory callee summary must fail callee non-vacuity");
          }
        }
      }
    }

    // Finding 5: `exit_offsets` hints (interior or out-of-slice) must NEVER cut off reachable execution.
    // `48 89 f8 48 83 c0 01 c3` = mov rax, rdi; add rax, 1; ret (spec falsely claims `out == x`)
    {
      const specObj = {
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      };
      const parsedSp = parseAndValidateSpec(JSON.stringify(specObj), null);
      assert.equal(parsedSp.ok, true);
      if (parsedSp.ok) {
        const hBad = parseProofHints(
          JSON.stringify({ schema: "zerolang-proof-hints-v1", target: "linux-x86_64", exit_offsets: [3], invariants: [] }),
          parsedSp.spec,
        );
        assert.equal(hBad.ok, false, "Finding 5: proof.json exit_offsets must be refused");
        if (!hBad.ok) assert.equal(hBad.code, "prove-invalid-exit-offset");

        // Even via options.fragmentExits, an interior offset (3 inside [0, 8)) MUST be refused!
        const emInt = emitX64ProofVcs([0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 0x01, 0xc3], parsedSp.spec, null, { fragmentExits: [3] });
        assert.equal(emInt.ok, false);
        if (!emInt.ok) assert.equal(emInt.code, "prove-invalid-exit-offset");
      }
    }

    // Finding 6: `ret_exprs` must NEVER override an imported contract's return-register bindings.
    {
      const contractText = readFileSync(join(ROOT, "catalog/core/fnv1a_64@0.0.0/contract.json"), "utf8");
      const specText = readFixture("core-fnv1a_64.spec.json");
      const parsedSp = parseAndValidateSpec(specText, contractText);
      assert.equal(parsedSp.ok, true);
      if (parsedSp.ok) {
        const hBad = parseProofHints(
          JSON.stringify({
            schema: "zerolang-proof-hints-v1",
            target: "linux-x86_64",
            ret_exprs: { hash: { op: "reg", name: "rdi", sort: "u64" } },
            invariants: [],
          }),
          parsedSp.spec,
        );
        assert.equal(hBad.ok, false, "Finding 6: ret_exprs on contract-backed return must be refused");
        if (!hBad.ok) assert.equal(hBad.code, "hints-contract-mismatch");

        const emBad = emitX64ProofVcs(
          [0x48, 0x31, 0xc0, 0xc3],
          parsedSp.spec,
          {
            schema: "zerolang-proof-hints-v1",
            target: "linux-x86_64",
            regBindings: [],
            retBindings: [],
            retExprs: [{ result: "hash", expr: { op: "reg", name: "rdi", sort: "u64" } }],
            invariants: [],
          },
        );
        assert.equal(emBad.ok, false);
        if (!emBad.ok) assert.equal(emBad.code, "prove-contract-reg-conflict");
      }
    }

    // Finding 7: unproved entry hints (`entry_assumes`, `vec_splats`, `stack_u8_assumes`) must NOT strengthen preconditions.
    {
      const hexP = join(tmpDir, "f7.hex");
      const specP = join(tmpDir, "f7.spec.json");
      const hintsP = join(tmpDir, "f7.proof.json");
      writeFileSync(hexP, "48 89 f8 c3\n", "utf8"); // mov rax, rdi; ret
      const specObj = {
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
      };
      const hintsObj = {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        entry_assumes: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 0 } }],
        invariants: [],
      };
      writeFileSync(specP, JSON.stringify(specObj), "utf8");
      writeFileSync(hintsP, JSON.stringify(hintsObj), "utf8");
      if (hasZ3) {
        const r = runZero(["--experimental=prove", "prove", "--hex", hexP, "--spec", specP, "--hints", hintsP, "--solver", "z3"]);
        assert.equal(r.status, 1, "Finding 7: unproved entry_assumes [x == 0] must REFUTE on vc_entry_assume_0");
        const j = JSON.parse(r.stdout) as { verdict: string; vcs: { name: string; status: string }[] };
        assert.equal(j.verdict, "REFUTED");
        assert.ok(j.vcs.some((v) => v.name === "vc_entry_assume_0" && v.status === "sat"));
      }
      const parsedSp = parseAndValidateSpec(JSON.stringify(specObj), null);
      assert.equal(parsedSp.ok, true);
      if (parsedSp.ok) {
        const hVec = parseProofHints(
          JSON.stringify({ schema: "zerolang-proof-hints-v1", target: "linux-x86_64", vec_splats: { zmm15: { op: "lit", sort: "u8", v: 10 } }, invariants: [] }),
          parsedSp.spec,
        );
        assert.equal(hVec.ok, false);
        if (!hVec.ok) assert.equal(hVec.code, "prove-unproved-entry-hint");
      }
    }

    // High Finding 2 (at f60631de): `--callee` MUST byte-compare callee bytes against the caller's linked image.
    {
      const scalarCallee = `-0x120:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json")}`;
      // (a) Unlinked single-routine hex where `start + (-0x120) < 0` MUST fail closed with `prove-callee-bytes-mismatch`!
      const unlinkedRes = runZero([
        "--experimental=prove", "prove",
        "--hex", join(FIXTURES, "0grep-count_lf_sse2.hex"),
        "--spec", join(FIXTURES, "0grep-count_lf_sse2.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json"),
        "--smt-only",
        "--callee", scalarCallee,
        "--solver", "none",
      ]);
      assert.equal(unlinkedRes.status, 1);
      assert.equal((JSON.parse(unlinkedRes.stdout) as { code: string }).code, "prove-callee-bytes-mismatch");

      // (b) Linked image with 1 byte mutated at 0x00000 (disagreeing with callee .hex) MUST fail closed!
      const badLinked = join(tmpDir, "bad-linked.hex");
      const origLinked = readFixture("0grep-count_lf_linked.hex");
      writeFileSync(badLinked, origLinked.replace("00000: 31 c0", "00000: 31 c9"), "utf8");
      const mismatchRes = runZero([
        "--experimental=prove", "prove",
        "--hex", badLinked,
        "--offset", "0x120",
        "--length", "113",
        "--spec", join(FIXTURES, "0grep-count_lf_sse2.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json"),
        "--smt-only",
        "--callee", scalarCallee,
        "--solver", "none",
      ]);
      assert.equal(mismatchRes.status, 1);
      assert.equal((JSON.parse(mismatchRes.stdout) as { code: string }).code, "prove-callee-bytes-mismatch");
    }

    // High Finding 3 (at f60631de): callee adapter MUST PROVE `callee.ensures` entails the summary assumed by caller.
    // Callee `31 c0 c3` (`xor eax, eax; ret`) genuinely PROVES `ensures: [mem_unchanged_all, count == 0]`
    // even with an `lf_count` fold declared, yet does NOT entail `rax == fold_at(lf_count, len)` -> MUST be refused!
    if (hasZ3) {
      const zeroCalleeHex = join(tmpDir, "zero-callee.hex");
      const zeroCalleeSpec = join(tmpDir, "zero-callee.spec.json");
      const linkedZero = join(tmpDir, "linked-zero.hex");
      writeFileSync(zeroCalleeHex, "31 c0 c3\n", "utf8");
      const scalarSpObj = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as { ensures: unknown[] };
      scalarSpObj.ensures = [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } },
      ];
      writeFileSync(zeroCalleeSpec, JSON.stringify(scalarSpObj), "utf8");
      // Build a linked image with `31 c0 c3` at 0x00000 and count_lf_sse2 at 0x00120
      const sse2Hex = readFixture("0grep-count_lf_linked.hex").split("\n").filter((l) => !l.startsWith("00000:") && !l.startsWith("00010:")).join("\n");
      writeFileSync(linkedZero, "00000: 31 c0 c3\n" + sse2Hex + "\n", "utf8");
      const badEntail = runZero([
        "--experimental=prove", "prove",
        "--hex", linkedZero,
        "--offset", "0x120",
        "--length", "113",
        "--spec", join(FIXTURES, "0grep-count_lf_sse2.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json"),
        "--smt-only",
        "--callee", `-0x120:${zeroCalleeHex}:${zeroCalleeSpec}`,
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(badEntail.status, 1, "High Finding 3: callee whose ensures is count==0 must fail summary entailment");
      assert.equal((JSON.parse(badEntail.stdout) as { code: string }).code, "prove-callee-summary-unentailed");

      // High Input-Binding Finding (at 7abf8049): a callee proved with `reg_bindings` on OTHER
      // registers (`r8`/`r9` instead of caller-assumed `rdi`/`rsi`) MUST NEVER certify the caller!
      // Wrap `0grep-count_lf_scalar.hex` with `mov rdi, r8; mov rsi, r9` (`4c 89 c7 4c 89 ce`, 6 B)
      // and shift its single loop invariant offset by +6 (`0x0b` -> `0x11`).
      const r8CalleeHex = join(tmpDir, "r8-callee.hex");
      const r8CalleeHints = join(tmpDir, "r8-callee.proof.json");
      const linkedR8 = join(tmpDir, "linked-r8.hex");
      const scalarRawBytes = readFixture("0grep-count_lf_scalar.hex").replace(/[#;][^\n]*/g, "").replace(/[0-9a-fA-F]+:/g, "").trim().replace(/\s+/g, " ");
      const r8BytesHex = "4c 89 c7 4c 89 ce " + scalarRawBytes;
      writeFileSync(r8CalleeHex, r8BytesHex + "\n", "utf8");
      const origScalarHints = JSON.parse(readFixture("0grep-count_lf_scalar.x86_64.proof.json")) as {
        reg_bindings?: Record<string, string>;
        invariants: { offset: string; [k: string]: unknown }[];
        [k: string]: unknown;
      };
      origScalarHints.reg_bindings = { p: "r8", len: "r9" };
      for (const inv of origScalarHints.invariants) {
        const off = parseInt(inv.offset.replace(/^0x/i, ""), 16);
        inv.offset = "0x" + (off + 6).toString(16);
      }
      writeFileSync(r8CalleeHints, JSON.stringify(origScalarHints), "utf8");
      // Confirm the r8/r9 callee genuinely PROVES on its own against 0grep-count_lf_scalar.spec.json!
      const r8Self = runZero([
        "--experimental=prove", "prove",
        "--hex", r8CalleeHex,
        "--spec", join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
        "--hints", r8CalleeHints,
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(r8Self.status, 0, `r8/r9 callee should prove standalone: ${r8Self.stdout}`);
      assert.equal((JSON.parse(r8Self.stdout) as { verdict: string }).verdict, "PROVED");
      // Now link r8Callee at 0x00000 alongside count_lf_sse2 at 0x00120 and verify caller REFUSES binding mismatch!
      writeFileSync(linkedR8, "00000: " + r8BytesHex + "\n" + sse2Hex + "\n", "utf8");
      const badBind = runZero([
        "--experimental=prove", "prove",
        "--hex", linkedR8,
        "--offset", "0x120",
        "--length", "113",
        "--spec", join(FIXTURES, "0grep-count_lf_sse2.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_sse2.x86_64.proof.json"),
        "--smt-only",
        "--callee", `-0x120:${r8CalleeHex}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${r8CalleeHints}`,
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(badBind.status, 1, "High Input-Binding Finding: callee proved on r8/r9 must NOT certify caller passing rdi/rsi");
      assert.equal((JSON.parse(badBind.stdout) as { code: string }).code, "prove-callee-binding-mismatch");
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR #623 Security Review medium findings (1-3): callee SIMD/opmask clobbers, setVecLanes cache invalidation, and callee scalar min/max bounds", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (process.env["ZERO_REQUIRE_Z3"] === "1") assert.equal(hasZ3, true);
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-pr623-med-"));
  try {
    // Finding 1 (MEDIUM): applying a verified callee's summary MUST havoc decoded SIMD and opmask writes.
    // (1a) SIMD clobber: callee executes `pxor xmm0, xmm0` before `count_lf_scalar`; caller loads 0x01010101
    //      into xmm0, calls callee, reads xmm0 back into eax, and falsely claims res == 0x01010101.
    // (1b) Opmask clobber: callee executes `xor eax, eax; kmovq k1, rax` before `count_lf_scalar`; caller loads
    //      k1 = 1, calls callee, reads k1 back into rax, and falsely claims res == 1.
    if (hasZ3) {
      const scalarRawBytes = readFixture("0grep-count_lf_scalar.hex")
        .replace(/[#;][^\n]*/g, "")
        .replace(/[0-9a-fA-F]+:/g, "")
        .trim()
        .replace(/\s+/g, " ");
      const origScalarHints = JSON.parse(readFixture("0grep-count_lf_scalar.x86_64.proof.json")) as {
        invariants: { offset: string; [k: string]: unknown }[];
        [k: string]: unknown;
      };
      const shiftHints = (delta: number): string => {
        const clone = JSON.parse(JSON.stringify(origScalarHints)) as typeof origScalarHints;
        for (const inv of clone.invariants) {
          const off = parseInt(inv.offset.replace(/^0x/i, ""), 16);
          inv.offset = "0x" + (off + delta).toString(16);
        }
        return JSON.stringify(clone);
      };
      const baseScalarSpec = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as {
        params: unknown[];
        returns: unknown[];
        folds: unknown[];
        requires: unknown[];
        ensures: unknown[];
        schema: string;
      };

      // (1a) SIMD clobber (`pxor xmm0, xmm0` = 66 0f ef c0, 4 bytes)
      const simdCalleeHex = join(tmpDir, "simd-callee.hex");
      const simdCalleeHints = join(tmpDir, "simd-callee.proof.json");
      const simdLinkedHex = join(tmpDir, "simd-linked.hex");
      const simdCallerSpec = join(tmpDir, "simd-caller.spec.json");
      const simdCalleeBytes = "66 0f ef c0 " + scalarRawBytes;
      writeFileSync(simdCalleeHex, simdCalleeBytes + "\n", "utf8");
      writeFileSync(simdCalleeHints, shiftHints(4), "utf8");
      // Caller at 0x100: mov eax, 0x01010101; movd xmm0, eax; call -0x100 (rel32=-0x10e=f2 fe ff ff); movd eax, xmm0; ret
      const simdCallerBytes = "b8 01 01 01 01 66 0f 6e c0 e8 f2 fe ff ff 66 0f 7e c0 c3";
      writeFileSync(simdLinkedHex, `00000: ${simdCalleeBytes}\n00100: ${simdCallerBytes}\n`, "utf8");
      writeFileSync(
        simdCallerSpec,
        JSON.stringify({
          ...baseScalarSpec,
          returns: [{ name: "res", sort: "u32" }],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u32", v: "0x01010101" } },
          ],
        }),
        "utf8",
      );
      const simdRes = runZero([
        "--experimental=prove", "prove",
        "--hex", simdLinkedHex,
        "--offset", "0x100",
        "--length", "19",
        "--spec", simdCallerSpec,
        "--smt-only",
        "--callee", `-0x100:${simdCalleeHex}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${simdCalleeHints}`,
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(simdRes.status, 1, `Finding 1a: callee writing xmm0 must havoc caller xmm0: ${simdRes.stdout}`);
      assert.equal((JSON.parse(simdRes.stdout) as { verdict: string }).verdict, "REFUTED");

      // (1b) Opmask clobber (`xor eax, eax; kmovq k1, rax` = 31 c0 c4 e1 fb 92 c8, 7 bytes)
      const maskCalleeHex = join(tmpDir, "mask-callee.hex");
      const maskCalleeHints = join(tmpDir, "mask-callee.proof.json");
      const maskLinkedHex = join(tmpDir, "mask-linked.hex");
      const maskCallerSpec = join(tmpDir, "mask-caller.spec.json");
      const maskCalleeBytes = "31 c0 c4 e1 fb 92 c8 " + scalarRawBytes;
      writeFileSync(maskCalleeHex, maskCalleeBytes + "\n", "utf8");
      writeFileSync(maskCalleeHints, shiftHints(7), "utf8");
      // Caller at 0x100: mov eax, 1; kmovq k1, rax; call -0x100 (rel32=-0x10f=f1 fe ff ff); kmovq rax, k1; ret
      const maskCallerBytes = "b8 01 00 00 00 c4 e1 fb 92 c8 e8 f1 fe ff ff c4 e1 fb 93 c1 c3";
      writeFileSync(maskLinkedHex, `00000: ${maskCalleeBytes}\n00100: ${maskCallerBytes}\n`, "utf8");
      writeFileSync(
        maskCallerSpec,
        JSON.stringify({
          ...baseScalarSpec,
          returns: [{ name: "res", sort: "u64" }],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u64", v: 1 } },
          ],
        }),
        "utf8",
      );
      const maskRes = runZero([
        "--experimental=prove", "prove",
        "--hex", maskLinkedHex,
        "--offset", "0x100",
        "--length", "21",
        "--spec", maskCallerSpec,
        "--smt-only",
        "--callee", `-0x100:${maskCalleeHex}:${join(FIXTURES, "0grep-count_lf_scalar.spec.json")}:${maskCalleeHints}`,
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(maskRes.status, 1, `Finding 1b: callee writing k1 must havoc caller k1: ${maskRes.stdout}`);
      assert.equal((JSON.parse(maskRes.stdout) as { verdict: string }).verdict, "REFUTED");
    }

    // Finding 2 (MEDIUM): setVecLanes MUST invalidate cached comparison metadata (`vecCmpBits` and `vecCmpRange`).
    // Sequence: `vpcmpeqb ymm0, ymm0, ymm0; vpxord ymm0, ymm0, ymm0; vpmovmskb eax, ymm0; ret`
    // Runtime result is ALWAYS `eax == 0` (vpxord zeroed ymm0), NEVER `0xffffffff`.
    if (hasZ3) {
      const f2Hex = join(tmpDir, "f2-vpxord.hex");
      const f2BadSpec = join(tmpDir, "f2-bad.spec.json");
      const f2GoodSpec = join(tmpDir, "f2-good.spec.json");
      writeFileSync(f2Hex, "c5 fd 74 c0 62 f1 7d 28 ef c0 c5 fd d7 c0 c3\n", "utf8");
      const mkSpec = (expected: string) =>
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [],
          returns: [{ name: "res", sort: "u32" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u32", v: expected } }],
        });
      writeFileSync(f2BadSpec, mkSpec("0xffffffff"), "utf8");
      writeFileSync(f2GoodSpec, mkSpec("0"), "utf8");

      const badRes = runZero([
        "--experimental=prove", "prove",
        "--hex", f2Hex,
        "--spec", f2BadSpec,
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(badRes.status, 1, `Finding 2: stale vecCmpBits after vpxord must NOT prove 0xffffffff: ${badRes.stdout}`);
      assert.equal((JSON.parse(badRes.stdout) as { verdict: string }).verdict, "REFUTED");

      const goodRes = runZero([
        "--experimental=prove", "prove",
        "--hex", f2Hex,
        "--spec", f2GoodSpec,
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(goodRes.status, 0, `Finding 2: true result 0 after self-zeroing vpxord should prove: ${goodRes.stdout}`);
      assert.equal((JSON.parse(goodRes.stdout) as { verdict: string }).verdict, "PROVED");

      // Also verify `vecCmpRange` invalidation when `vpcmpeqb` compares memory `[rdi]` before `vpxord`.
      // `mov eax, 0x0a; vmovd xmm1, eax; vpbroadcastb ymm1, xmm1; vpcmpeqb ymm0, ymm1, [rdi]; vpxord ymm0, ymm0, ymm0; vpmovmskb eax, ymm0; ret`
      const f2RangeHex = join(tmpDir, "f2-range.hex");
      const f2RangeBadSpec = join(tmpDir, "f2-range-bad.spec.json");
      writeFileSync(f2RangeHex, "b8 0a 00 00 00 c5 f9 6e c8 c4 e2 7d 78 c9 c5 f5 74 07 62 f1 7d 28 ef c0 c5 fd d7 c0 c3\n", "utf8");
      writeFileSync(
        f2RangeBadSpec,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 32 }],
          returns: [{ name: "res", sort: "u32" }],
          requires: [{ op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 10 } }],
          ensures: [{ op: "ne", a: { op: "result", name: "res" }, b: { op: "lit", sort: "u32", v: 0 } }],
        }),
        "utf8",
      );
      const badRangeRes = runZero([
        "--experimental=prove", "prove",
        "--hex", f2RangeHex,
        "--spec", f2RangeBadSpec,
        "--smt-only",
        "--solver", "z3",
        "--timeout-ms", "15000",
      ]);
      assert.equal(badRangeRes.status, 1, `Finding 2: stale vecCmpRange after vpxord must NOT prove res != 0: ${badRangeRes.stdout}`);
      assert.equal((JSON.parse(badRangeRes.stdout) as { verdict: string }).verdict, "REFUTED");
    }

    // Finding 3 (MEDIUM): callee adapter MUST enforce callee scalar parameter `min`/`max` assumptions
    // as call-site obligations against actual argument registers before applying postconditions.
    // Callee `31 c0 c3` (`xor eax, eax; ret`) genuinely proves `count == fold_at(lf_count, len)` under
    // `len: { min: 0, max: 0 }`, yet MUST NOT certify callers that invoke it with non-zero lengths!
    if (hasZ3) {
      const scalarParsed = parseAndValidateSpec(readFixture("0grep-count_lf_scalar.spec.json"), null);
      assert.equal(scalarParsed.ok, true);
      if (scalarParsed.ok) {
        const len0CalleeSpec: RoutineSpec = {
          ...scalarParsed.spec,
          params: scalarParsed.spec.params.map((p) =>
            p.kind === "int" && p.name === "len" ? { ...p, min: u65Zero(), max: u65Zero() } : p,
          ),
        };
        // (3a) Confirm `xor eax, eax; ret` genuinely PROVES standalone under `len: { min: 0, max: 0 }`!
        const selfEm = emitX64ProofVcs([0x31, 0xc0, 0xc3], len0CalleeSpec, null);
        assert.equal(selfEm.ok, true);
        if (selfEm.ok) {
          for (const vc of selfEm.vcs) {
            const r = runSmt2("z3", vc.smt2, 15_000);
            assert.equal(r.status, vc.kind === "non_vacuity" ? "sat" : "unsat", `len0 callee VC ${vc.name}: ${r.status}`);
          }
        }

        const rdiExpr: SpecExpr = { op: "reg", name: "rdi", sort: "u64" };
        const rsiExpr: SpecExpr = { op: "reg", name: "rsi", sort: "u64" };
        const pExpr: SpecExpr = { op: "param", name: "p" };
        const lenExpr: SpecExpr = { op: "param", name: "len" };
        const offExpr: SpecExpr = { op: "bin", binOp: "sub", a: rdiExpr, b: pExpr };
        const baseCallReqs: SpecExpr[] = [
          { op: "cmp", cmpOp: "uge", a: rdiExpr, b: pExpr },
          { op: "cmp", cmpOp: "ule", a: rsiExpr, b: lenExpr },
          { op: "cmp", cmpOp: "eq", a: { op: "bin", binOp: "add", a: offExpr, b: rsiExpr }, b: lenExpr },
        ];
        const claimedEnsures: SpecExpr[] = [
          { op: "mem_unchanged_all" },
          {
            op: "cmp",
            cmpOp: "eq",
            a: { op: "reg", name: "rax", sort: "u64" },
            b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } },
          },
        ];

        // (3b) Omitting callee scalar min/max bounds from call-site requires MUST fail summary entailment!
        const omittedEntail = emitCalleeSummaryEntailmentVcs(
          len0CalleeSpec,
          null,
          scalarParsed.spec,
          null,
          [{ calleeParam: "p", expectedReg: "rdi" }, { calleeParam: "len", expectedReg: "rsi" }],
          claimedEnsures,
          baseCallReqs,
        );
        assert.equal(omittedEntail.ok, true);
        if (omittedEntail.ok) {
          const reqVc = omittedEntail.vcs.find((v) => v.name === "vc_callee_requires_entailed");
          assert.ok(reqVc !== undefined, "Finding 3b: vc_callee_requires_entailed must be emitted for callee scalar min/max bounds");
          const er = runSmt2("z3", reqVc.smt2, 15_000);
          assert.equal(er.status, "sat", "Finding 3b: omitting callee len<=0 bound must fail entailment (sat)");
        }

        // (3c) Adding callee scalar min/max bounds as call-site obligations via `buildCalleeScalarBoundObligations`
        //      MUST refute a caller (`call -0x100; ret`) that calls the `len==0` helper with arbitrary `len`!
        const boundRes = buildCalleeScalarBoundObligations(len0CalleeSpec, null);
        assert.equal(boundRes.ok, true);
        if (boundRes.ok) {
          assert.equal(boundRes.obligations.length, 2);
          const fullCallReqs: SpecExpr[] = [...baseCallReqs, ...boundRes.obligations];
          const fullEntail = emitCalleeSummaryEntailmentVcs(
            len0CalleeSpec,
            null,
            scalarParsed.spec,
            null,
            [{ calleeParam: "p", expectedReg: "rdi" }, { calleeParam: "len", expectedReg: "rsi" }],
            claimedEnsures,
            fullCallReqs,
          );
          assert.equal(fullEntail.ok, true);
          if (fullEntail.ok) {
            for (const vc of fullEntail.vcs) {
              const er = runSmt2("z3", vc.smt2, 15_000);
              assert.equal(er.status, "unsat", `Finding 3c entail VC ${vc.name} should be unsat`);
            }
          }
          // Caller: `call -0x100` (`e8 fb fe ff ff`, next RIP = 5, target = 5 - 0x105 = -0x100); `ret` (`c3`)
          const callerBytes = [0xe8, 0xfb, 0xfe, 0xff, 0xff, 0xc3];
          const callerEm = emitX64ProofVcs(callerBytes, scalarParsed.spec, null, {
            verifiedCallees: [{
              target: -0x100,
              tailCall: false,
              clobbers: ["rax"],
              requires: fullCallReqs,
              ensures: [{
                op: "cmp",
                cmpOp: "eq",
                a: { op: "reg", name: "rax", sort: "u64" },
                b: { op: "bin", binOp: "sub", a: { op: "fold_at", name: "lf_count", index: lenExpr }, b: { op: "fold_at", name: "lf_count", index: offExpr } },
              }],
            }],
          });
          assert.equal(callerEm.ok, true);
          if (callerEm.ok) {
            const proofVc = callerEm.vcs.find((v) => v.kind === "proof");
            assert.ok(proofVc !== undefined);
            const cr = runSmt2("z3", proofVc.smt2, 15_000);
            assert.equal(cr.status, "sat", "Finding 3c: caller passing arbitrary len to len==0 callee must REFUTE (sat)");
          }
        }
      }
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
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
    assert.equal(okFuncV2.status, 0, okFuncV2.stdout + okFuncV2.stderr);
    const jFuncV2 = JSON.parse(okFuncV2.stdout) as { ok: boolean; verdict: string; profile: string };
    assert.equal(jFuncV2.ok, true);
    assert.equal(jFuncV2.verdict, "EMITTED");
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
    assert.equal(okLeafV1.status, 0, okLeafV1.stdout + okLeafV1.stderr);
    assert.equal((JSON.parse(okLeafV1.stdout) as { profile: string }).profile, "zerolang-leaf-v1");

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

test("callee soundness: return-address slot [rsp-8] and callee stack window [rsp-16] havoced with CPU confirmation", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-callee-stack-sound-"));
  const guestBin = join(ROOT, "dist", "guest-exec");
  const canRunCpu = process.platform === "linux" && process.arch === "x64" && existsSync(guestBin);
  const runCpu = (code: Uint8Array, stdinBytes: Uint8Array = new Uint8Array(0)): { outcome: string; result?: string; signal?: number | null } => {
    const codePath = join(tmpDir, `cpu-${String(Math.random()).slice(2)}.bin`);
    const inPath = join(tmpDir, `in-${String(Math.random()).slice(2)}.bin`);
    writeFileSync(codePath, code);
    writeFileSync(inPath, stdinBytes);
    const r = spawnSync(guestBin, [
      "--code", codePath, "--stdin", inPath,
      "--timeout-ms", "1000", "--cpu-ms", "1000", "--rss-bytes", "67108864",
      "--stdout-cap", "4096", "--stderr-cap", "4096", "--allow-no-namespaces",
    ], { encoding: "utf8" });
    return JSON.parse(r.stdout) as { outcome: string; result?: string; signal?: number | null };
  };
  try {
    const scalarHexPath = join(FIXTURES, "0grep-count_lf_scalar.hex");
    const scalarSpecPath = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
    const scalarHintsPath = join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json");
    const scalarRaw = readFixture("0grep-count_lf_scalar.hex")
      .replace(/[#;][^\n]*/g, "")
      .replace(/[0-9a-fA-F]+:/g, "")
      .trim()
      .replace(/\s+/g, " ");
    const scalarBytes = scalarRaw.split(" ").map((x) => parseInt(x, 16));

    // (1a) 16-byte caller: `mov byte [rsp-8], 0; call count_lf_scalar; movzx eax, byte [rsp-8]; ret`
    //      At 0x40 calling 0x02 (rel32 = -0x48 = b8 ff ff ff), return address ends in 0x4a on the CPU.
    const caller16 = [0xc6, 0x44, 0x24, 0xf8, 0x00, 0xe8, 0xb8, 0xff, 0xff, 0xff, 0x0f, 0xb6, 0x44, 0x24, 0xf8, 0xc3];
    if (canRunCpu) {
      const img = new Uint8Array(0x60);
      img[0] = 0xeb; img[1] = 0x3e; // jmp 0x40
      img.set(scalarBytes, 0x02);
      img.set(caller16, 0x40);
      const cpu = runCpu(img);
      assert.equal(cpu.outcome, "returned");
      assert.equal(cpu.result, "0x4a", "CPU must return return-address low byte 0x4a from [rsp-8]");
    }
    const linked16 = join(tmpDir, "linked-rsp8.hex");
    writeFileSync(
      linked16,
      `00000: eb 3e ${scalarRaw}\n00040: ${caller16.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`,
      "utf8",
    );
    for (const stackBytes of [0, 136]) {
      const spObj = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as {
        ensures: unknown[];
        stack_bytes?: number;
      };
      spObj.ensures = [{ op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } }];
      if (stackBytes > 0) spObj.stack_bytes = stackBytes;
      const spPath = join(tmpDir, `rsp8-${String(stackBytes)}.spec.json`);
      writeFileSync(spPath, JSON.stringify(spObj), "utf8");
      const res = runZero([
        "--experimental=prove", "prove",
        "--hex", linked16, "--offset", "0x40", "--length", "16",
        "--spec", spPath, "--smt-only",
        "--callee", `-0x3e:${scalarHexPath}:${scalarSpecPath}:${scalarHintsPath}`,
        "--solver", "z3", "--timeout-ms", "15000",
      ]);
      assert.equal(res.status, 1, `caller reading [rsp-8] after call (stack_bytes=${String(stackBytes)}) must REFUTE: ${res.stdout}`);
      assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "REFUTED");
    }

    // (1b) Callee that does `push rbx; <count_lf_scalar>; pop rbx; ret` (`stack_bytes: 8`).
    //      Caller stores 0 at [rsp-16], sets ebx=0x77, calls callee, reads [rsp-16]: CPU returns 0x77.
    const pushRbxBytes = [0x53, ...scalarBytes.slice(0, scalarBytes.length - 1), 0x5b, 0xc3];
    const pushRbxHex = join(tmpDir, "push-rbx-callee.hex");
    writeFileSync(pushRbxHex, pushRbxBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    const pushRbxSpecObj = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as { stack_bytes?: number };
    pushRbxSpecObj.stack_bytes = 8;
    const pushRbxSpec = join(tmpDir, "push-rbx-callee.spec.json");
    writeFileSync(pushRbxSpec, JSON.stringify(pushRbxSpecObj), "utf8");
    const origScalarHints = JSON.parse(readFixture("0grep-count_lf_scalar.x86_64.proof.json")) as {
      invariants: { offset: string; [k: string]: unknown }[];
      [k: string]: unknown;
    };
    for (const inv of origScalarHints.invariants) {
      const off = parseInt(inv.offset.replace(/^0x/i, ""), 16);
      inv.offset = "0x" + (off + 1).toString(16);
    }
    const pushRbxHints = join(tmpDir, "push-rbx-callee.proof.json");
    writeFileSync(pushRbxHints, JSON.stringify(origScalarHints), "utf8");
    // Confirm push_rbx_count_lf proves standalone!
    const selfRes = runZero([
      "--experimental=prove", "prove",
      "--hex", pushRbxHex, "--spec", pushRbxSpec, "--hints", pushRbxHints,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(selfRes.status, 0, `push_rbx_count_lf should prove standalone: ${selfRes.stdout}`);
    assert.equal((JSON.parse(selfRes.stdout) as { verdict: string }).verdict, "PROVED");

    // Caller at 0x50: `mov ebx, 0x77; mov byte [rsp-16], 0; call 0x02 (rel32=-0x5d=a3 ff ff ff); movzx eax, byte [rsp-16]; ret`
    const callerRsp16 = [
      0xbb, 0x77, 0x00, 0x00, 0x00,
      0xc6, 0x44, 0x24, 0xf0, 0x00,
      0xe8, 0xa3, 0xff, 0xff, 0xff,
      0x0f, 0xb6, 0x44, 0x24, 0xf0,
      0xc3,
    ];
    if (canRunCpu) {
      const img = new Uint8Array(0x80);
      img[0] = 0xeb; img[1] = 0x4e; // jmp 0x50
      img.set(pushRbxBytes, 0x02);
      img.set(callerRsp16, 0x50);
      const cpu = runCpu(img);
      assert.equal(cpu.outcome, "returned");
      assert.equal(cpu.result, "0x77", "CPU must return 0x77 overwritten by callee push rbx at [rsp-16]");
    }
    const linkedRsp16 = join(tmpDir, "linked-rsp16.hex");
    writeFileSync(
      linkedRsp16,
      `00000: eb 4e ${pushRbxBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n00050: ${callerRsp16.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`,
      "utf8",
    );
    const sp256Obj = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as { ensures: unknown[]; stack_bytes?: number };
    sp256Obj.stack_bytes = 256;
    sp256Obj.ensures = [{ op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } }];
    const sp256Path = join(tmpDir, "rsp16.spec.json");
    writeFileSync(sp256Path, JSON.stringify(sp256Obj), "utf8");
    const rsp16Res = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedRsp16, "--offset", "0x50", "--length", String(callerRsp16.length),
      "--spec", sp256Path, "--smt-only",
      "--callee", `-0x4e:${pushRbxHex}:${pushRbxSpec}:${pushRbxHints}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rsp16Res.status, 1, `caller reading [rsp-16] after callee push rbx must REFUTE: ${rsp16Res.stdout}`);
    assert.equal((JSON.parse(rsp16Res.stdout) as { verdict: string }).verdict, "REFUTED");

    // (1c) Private-stack writes count as memory clobbers: even a caller local at [rsp] above the callee's
    //      frame is havoced when the callee has `stack_bytes > 0` / `push` (mem_unchanged_all exempts priv stack).
    //      Caller at 0x50: `sub rsp, 16; mov byte [rsp], 0; call 0x02 (next=0x5d, rel=-0x5b=a5 ff ff ff); movzx eax, byte [rsp]; add rsp, 16; ret`
    const callerAbove = [
      0x48, 0x83, 0xec, 0x10,
      0xc6, 0x04, 0x24, 0x00,
      0xe8, 0xa5, 0xff, 0xff, 0xff,
      0x0f, 0xb6, 0x04, 0x24,
      0x48, 0x83, 0xc4, 0x10,
      0xc3,
    ];
    const linkedAbove = join(tmpDir, "linked-above.hex");
    writeFileSync(
      linkedAbove,
      `00000: eb 4e ${pushRbxBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n00050: ${callerAbove.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`,
      "utf8",
    );
    const aboveRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedAbove, "--offset", "0x50", "--length", String(callerAbove.length),
      "--spec", sp256Path, "--smt-only",
      "--callee", `-0x4e:${pushRbxHex}:${pushRbxSpec}:${pushRbxHints}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(aboveRes.status, 1, `private-stack-writing callee must clobber mem: ${aboveRes.stdout}`);
    assert.equal((JSON.parse(aboveRes.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("callee soundness: edge-kind mismatch, separate pre-call VC with implicit checks, unread-slice & arg snapshotting", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-callee-call-"));
  const guestBin = join(ROOT, "dist", "guest-exec");
  const canRunCpu = process.platform === "linux" && process.arch === "x64" && existsSync(guestBin);
  try {
    const scalarHexPath = join(FIXTURES, "0grep-count_lf_scalar.hex");
    const scalarSpecPath = join(FIXTURES, "0grep-count_lf_scalar.spec.json");
    const scalarHintsPath = join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json");
    const scalarRaw = readFixture("0grep-count_lf_scalar.hex")
      .replace(/[#;][^\n]*/g, "")
      .replace(/[0-9a-fA-F]+:/g, "")
      .trim()
      .replace(/\s+/g, " ");
    const scalarBytes = scalarRaw.split(" ").map((x) => parseInt(x, 16));

    // (2a) Edge-kind mismatch: `call count_lf_scalar; mov eax, 99; ret` with `--callee-tail` MUST fail closed
    //      with `prove-callee-edge-mismatch`, and with `--callee` post-call `mov eax, 99` stays in scope -> REFUTED.
    const postCallBytes = [0xe8, 0xbb, 0xff, 0xff, 0xff, 0xb8, 0x63, 0x00, 0x00, 0x00, 0xc3]; // at 0x40 calling 0x00
    const linkedPost = join(tmpDir, "linked-postcall.hex");
    writeFileSync(linkedPost, `00000: ${scalarRaw}\n00040: ${postCallBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`, "utf8");
    const callerSpec136 = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as { ensures: unknown[]; stack_bytes?: number };
    callerSpec136.stack_bytes = 136;
    callerSpec136.ensures = [
      { op: "eq", a: { op: "result", name: "count" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
    ];
    const callerSpec136Path = join(tmpDir, "caller-136.spec.json");
    writeFileSync(callerSpec136Path, JSON.stringify(callerSpec136), "utf8");

    const badTailFlag = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedPost, "--offset", "0x40", "--length", String(postCallBytes.length),
      "--spec", callerSpec136Path, "--smt-only",
      "--callee-tail", `-0x40:${scalarHexPath}:${scalarSpecPath}:${scalarHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(badTailFlag.status, 1, `direct call with --callee-tail must fail closed: ${badTailFlag.stdout}`);
    assert.equal((JSON.parse(badTailFlag.stdout) as { code: string }).code, "prove-callee-edge-mismatch");

    const postInScope = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedPost, "--offset", "0x40", "--length", String(postCallBytes.length),
      "--spec", callerSpec136Path, "--smt-only",
      "--callee", `-0x40:${scalarHexPath}:${scalarSpecPath}:${scalarHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(postInScope.status, 1, `post-call mov eax, 99 must stay in scope and REFUTE: ${postInScope.stdout}`);
    assert.equal((JSON.parse(postInScope.stdout) as { verdict: string }).verdict, "REFUTED");

    // Tail jump passed `--callee` (instead of `--callee-tail`) must also fail closed with `prove-callee-edge-mismatch`.
    const tailJmpBytes = [0xe9, 0xbb, 0xff, 0xff, 0xff]; // jmp -0x40 from 0x40 -> 0x00
    const linkedTail = join(tmpDir, "linked-tail.hex");
    writeFileSync(linkedTail, `00000: ${scalarRaw}\n00040: ${tailJmpBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`, "utf8");
    const badCallFlag = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedTail, "--offset", "0x40", "--length", String(tailJmpBytes.length),
      "--spec", callerSpec136Path, "--smt-only",
      "--callee", `-0x40:${scalarHexPath}:${scalarSpecPath}:${scalarHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(badCallFlag.status, 1, `tail jmp with --callee must fail closed: ${badCallFlag.stdout}`);
    assert.equal((JSON.parse(badCallFlag.stdout) as { code: string }).code, "prove-callee-edge-mismatch");

    // Passing --callee with --target wasm32 must fail closed (usage error).
    const wasmCallee = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
      "--func", "0",
      "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
      "--callee", `-0x40:${scalarHexPath}:${scalarSpecPath}`,
      "--solver", "none",
    ]);
    assert.equal(wasmCallee.status, 2);

    // (2b) Separate pre-call VC: contradictory callee `ensures` (`0 == 1`) MUST NOT hide an unmet `requires`!
    const parsedSp = parseAndValidateSpec(JSON.stringify(callerSpec136), null);
    assert.equal(parsedSp.ok, true);
    if (parsedSp.ok) {
      const emPre = emitX64ProofVcs([0xe8, 0xbb, 0xff, 0xff, 0xff, 0xc3], parsedSp.spec, null, {
        verifiedCallees: [{
          target: -0x40,
          tailCall: false,
          clobbers: ["rax"],
          requires: [{ op: "cmp", cmpOp: "eq", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "lit", sort: "u64", raw: "0x1234", value: { lo: 0x1234, hi: 0, bit64: 0 }, boolValue: false } }],
          ensures: [{ op: "cmp", cmpOp: "eq", a: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false }, b: { op: "lit", sort: "u64", raw: "1", value: { lo: 1, hi: 0, bit64: 0 }, boolValue: false } }],
        }],
      });
      assert.equal(emPre.ok, true);
      if (emPre.ok) {
        const preVc = emPre.vcs.find((v) => v.name === "vc_entry_precall_0");
        assert.ok(preVc !== undefined, "must emit separate vc_entry_precall_0");
        assert.equal(preVc.smt2.indexOf("(= #x0000000000000000 #x0000000000000001)") < 0, true, "pre-call VC must not assume callee ensures");
        const rPre = runSmt2("z3", preVc.smt2, 15_000);
        assert.equal(rPre.status, "sat", "unmet pre-call requirement must refute even when callee ensures is contradictory");
      }
    }

    // Implicit non-null pointer check at call site: `xor edi, edi; xor esi, esi; call count_lf_scalar; ret`
    const nullArgCaller = [0x31, 0xff, 0x31, 0xf6, 0xe8, 0xb7, 0xff, 0xff, 0xff, 0xc3]; // at 0x40 -> call 0x00
    const linkedNull = join(tmpDir, "linked-nullarg.hex");
    writeFileSync(linkedNull, `00000: ${scalarRaw}\n00040: ${nullArgCaller.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`, "utf8");
    const nullSpecObj = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as { ensures: unknown[]; stack_bytes?: number };
    nullSpecObj.stack_bytes = 136;
    nullSpecObj.ensures = [{ op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } }];
    const nullSpecPath = join(tmpDir, "nullarg.spec.json");
    writeFileSync(nullSpecPath, JSON.stringify(nullSpecObj), "utf8");
    const nullArgRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedNull, "--offset", "0x40", "--length", String(nullArgCaller.length),
      "--spec", nullSpecPath, "--smt-only",
      "--callee", `-0x40:${scalarHexPath}:${scalarSpecPath}:${scalarHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(nullArgRes.status, 1, `passing NULL to non-nullable callee pointer must REFUTE: ${nullArgRes.stdout}`);
    assert.equal((JSON.parse(nullArgRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // (2c) Fold substitution unread-slice preservation: overlapping write to `[rdi]` before calling `count_lf_scalar`.
    //      At 0x40: `test rsi, rsi; jz +3; mov byte [rdi], 0; call 0x02 (next=0x4d, rel=-0x4b=b5 ff ff ff); ret`
    const overlapBytes = [0x48, 0x85, 0xf6, 0x74, 0x03, 0xc6, 0x07, 0x00, 0xe8, 0xb5, 0xff, 0xff, 0xff, 0xc3];
    if (canRunCpu) {
      // `guest-exec` maps `--stdin` read-only, so set up a writable 1-byte buffer containing `0x0a` on the stack
      // before entering `overlapBytes` at 0x40 (`sub rsp, 16; mov byte [rsp], 0x0a; mov rdi, rsp; mov esi, 1; call 0x40; add rsp, 16; ret`).
      const img = new Uint8Array(0x80);
      // 0x00: 48 83 ec 10 (4) sub rsp, 16
      // 0x04: c6 04 24 0a (4) mov byte [rsp], 10
      // 0x08: 48 89 e7    (3) mov rdi, rsp
      // 0x0b: be 01 00 00 00 (5) mov esi, 1
      // 0x10: e8 2b 00 00 00 (5) call 0x40 (next=0x15, 0x40-0x15=0x2b)
      // 0x15: 48 83 c4 10 (4) add rsp, 16
      // 0x19: c3          (1) ret
      const setup = [
        0x48, 0x83, 0xec, 0x10, 0xc6, 0x04, 0x24, 0x0a,
        0x48, 0x89, 0xe7, 0xbe, 0x01, 0x00, 0x00, 0x00,
        0xe8, 0x2b, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x10, 0xc3,
      ];
      img.set(setup, 0x00);
      // Place `count_lf_scalar` at 0x20, `overlapBytes` at 0x40 calling 0x20 (next=0x4d, rel=0x20-0x4d=-0x2d=d3 ff ff ff)
      img.set(scalarBytes, 0x20);
      const overlapCpu = [0x48, 0x85, 0xf6, 0x74, 0x03, 0xc6, 0x07, 0x00, 0xe8, 0xd3, 0xff, 0xff, 0xff, 0xc3];
      img.set(overlapCpu, 0x40);
      const codePath = join(tmpDir, "overlap.bin");
      const inPath = join(tmpDir, "overlap.in");
      writeFileSync(codePath, img);
      writeFileSync(inPath, Buffer.alloc(0));
      const r = spawnSync(guestBin, [
        "--code", codePath, "--stdin", inPath,
        "--timeout-ms", "1000", "--cpu-ms", "1000", "--rss-bytes", "67108864",
        "--stdout-cap", "4096", "--stderr-cap", "4096", "--allow-no-namespaces",
      ], { encoding: "utf8" });
      const cpu = JSON.parse(r.stdout) as { outcome: string; result?: string };
      assert.equal(cpu.outcome, "returned");
      assert.equal(cpu.result, "0x0", "CPU returns 0 on '\\n' after overwriting [rdi] with 0 (while entry lf_count == 1)");
    }
    const linkedOverlap = join(tmpDir, "linked-overlap.hex");
    writeFileSync(linkedOverlap, `00000: eb 3e ${scalarRaw}\n00040: ${overlapBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`, "utf8");
    const rwSpecObj = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as {
      params: { name: string; access?: string }[];
      ensures: unknown[];
      stack_bytes?: number;
    };
    rwSpecObj.params[0]!.access = "readwrite";
    rwSpecObj.stack_bytes = 136;
    rwSpecObj.ensures = [
      { op: "eq", a: { op: "result", name: "count" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
    ];
    const rwSpecPath = join(tmpDir, "overlap-rw.spec.json");
    writeFileSync(rwSpecPath, JSON.stringify(rwSpecObj), "utf8");
    const overlapRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedOverlap, "--offset", "0x40", "--length", String(overlapBytes.length),
      "--spec", rwSpecPath, "--smt-only",
      "--callee", `-0x3e:${scalarHexPath}:${scalarSpecPath}:${scalarHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(overlapRes.status, 1, `overlapping write to callee unread slice must REFUTE: ${overlapRes.stdout}`);
    assert.equal((JSON.parse(overlapRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // (2d) Argument snapshotting before clobbers: callee clobbers `rdi` (`inc rdi; dec rsi` loop),
    //      caller handles 1st byte then calls callee on `(rdi+1, rsi-1)` -> still PROVES!
    //      ptr_adv_count_lf (24 B): `xor eax, eax; test rsi, rsi; jz +16; cmp byte [rdi], 10; jne +3; inc rax; inc rdi; dec rsi; jnz -16; ret`
    const ptrAdvBytes = [
      0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x10,
      0x80, 0x3f, 0x0a, 0x75, 0x03, 0x48, 0xff, 0xc0,
      0x48, 0xff, 0xc7, 0x48, 0xff, 0xce, 0x75, 0xf0, 0xc3,
    ];
    const ptrAdvHex = join(tmpDir, "ptr-adv-callee.hex");
    writeFileSync(ptrAdvHex, ptrAdvBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    const ptrAdvHints = join(tmpDir, "ptr-adv-callee.proof.json");
    writeFileSync(ptrAdvHints, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      invariants: [{
        offset: "0x7",
        expr: {
          op: "and",
          args: [
            { op: "mem_unchanged_all" },
            { op: "uge", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "param", name: "p" } },
            { op: "ugt", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "lit", sort: "u64", v: 0 } },
            { op: "ule", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "len" } },
            { op: "eq", a: { op: "add", a: { op: "sub", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "param", name: "p" } }, b: { op: "reg", name: "rsi", sort: "u64" } }, b: { op: "param", name: "len" } },
            { op: "eq", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "fold_at", name: "lf_count", index: { op: "sub", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "param", name: "p" } } } },
            { op: "ule", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "sub", a: { op: "reg", name: "rdi", sort: "u64" }, b: { op: "param", name: "p" } } },
          ],
        },
        ranking: { op: "reg", name: "rsi", sort: "u64" },
      }],
    }), "utf8");
    // Caller at 0x40: `xor r8d, r8d; test rsi, rsi; jz +15; cmp byte [rdi], 10; jne +3; inc r8; inc rdi; dec rsi; call 0x00; add rax, r8; ret`
    // Offsets from 0x40:
    //   0x40: 45 31 c0       (3) xor r8d, r8d
    //   0x43: 48 85 f6       (3) test rsi, rsi
    //   0x46: 74 0e          (2) jz 0x56 (next=0x48, 0x48+0x0e=0x56)
    //   0x48: 80 3f 0a       (3) cmp byte [rdi], 10
    //   0x4b: 75 03          (2) jne 0x50
    //   0x4d: 49 ff c0       (3) inc r8
    //   0x50: 48 ff c7       (3) inc rdi
    //   0x53: 48 ff ce       (3) dec rsi
    //   0x56: e8 a5 ff ff ff (5) call 0x00 (next=0x5b, 0x00 - 0x5b = -0x5b = a5 ff ff ff)
    //   0x5b: 4c 01 c0       (3) add rax, r8
    //   0x5e: c3             (1) ret
    const snapCaller = [
      0x45, 0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x0e,
      0x80, 0x3f, 0x0a, 0x75, 0x03, 0x49, 0xff, 0xc0,
      0x48, 0xff, 0xc7, 0x48, 0xff, 0xce,
      0xe8, 0xa5, 0xff, 0xff, 0xff, 0x4c, 0x01, 0xc0, 0xc3,
    ];
    const linkedSnap = join(tmpDir, "linked-snap.hex");
    writeFileSync(
      linkedSnap,
      `00000: ${ptrAdvBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n00040: ${snapCaller.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`,
      "utf8",
    );
    const snapRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedSnap, "--offset", "0x40", "--length", String(snapCaller.length),
      "--spec", callerSpec136Path, "--smt-only",
      "--callee", `-0x40:${ptrAdvHex}:${scalarSpecPath}:${ptrAdvHints}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(snapRes.status, 0, `caller calling rdi-clobbering callee must PROVE via snapshotted __pre_rdi: ${snapRes.stdout}`);
    assert.equal((JSON.parse(snapRes.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("smt-only soundness: ret stack balance, return-address preservation, and memory access bounds with CPU confirmation", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-ret-bounds-sound-"));
  const guestBin = join(ROOT, "dist", "guest-exec");
  const canRunCpu = process.platform === "linux" && process.arch === "x64" && existsSync(guestBin);
  const runCpu = (code: Uint8Array): { outcome: string; signal?: number | null } => {
    const codePath = join(tmpDir, `cpu-${String(Math.random()).slice(2)}.bin`);
    const inPath = join(tmpDir, `in-${String(Math.random()).slice(2)}.bin`);
    writeFileSync(codePath, code);
    writeFileSync(inPath, new Uint8Array(0));
    const r = spawnSync(guestBin, [
      "--code", codePath, "--stdin", inPath,
      "--timeout-ms", "1000", "--cpu-ms", "1000", "--rss-bytes", "67108864",
      "--stdout-cap", "4096", "--stderr-cap", "4096", "--allow-no-namespaces",
    ], { encoding: "utf8" });
    return JSON.parse(r.stdout) as { outcome: string; signal?: number | null };
  };
  try {
    const zeroRetSpec = (stackBytes: number) => JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
      ],
      ...(stackBytes > 0 ? { stack_bytes: stackBytes } : {}),
    });

    // (3a) Unbalanced `xor eax, eax; push rax; ret` segfaults on CPU and MUST REFUTE under `--smt-only`.
    const pushRetBytes = [0x31, 0xc0, 0x50, 0xc3];
    if (canRunCpu) {
      const cpu = runCpu(new Uint8Array(pushRetBytes));
      assert.notEqual(cpu.outcome, "returned", "xor eax, eax; push rax; ret must crash on CPU");
      assert.equal(cpu.signal, 11, "expected SIGSEGV (11) on unbalanced push; ret");
    }
    const pushRetHex = join(tmpDir, "push-ret.hex");
    writeFileSync(pushRetHex, "31 c0 50 c3\n", "utf8");
    for (const sb of [0, 16]) {
      const sp = join(tmpDir, `zero-ret-${String(sb)}.spec.json`);
      writeFileSync(sp, zeroRetSpec(sb), "utf8");
      const res = runZero([
        "--experimental=prove", "prove",
        "--hex", pushRetHex, "--spec", sp, "--smt-only",
        "--solver", "z3", "--timeout-ms", "15000",
      ]);
      assert.equal(res.status, 1, `unbalanced push; ret (stack_bytes=${String(sb)}) must REFUTE: ${res.stdout}`);
      assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "REFUTED");
    }

    // (3b) Clobbering saved return address `mov qword [rsp], 0; xor eax, eax; ret` segfaults on CPU and MUST REFUTE.
    const clobRetBytes = [0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3];
    if (canRunCpu) {
      const cpu = runCpu(new Uint8Array(clobRetBytes));
      assert.notEqual(cpu.outcome, "returned", "overwriting [rsp] before ret must crash on CPU");
      assert.equal(cpu.signal, 11, "expected SIGSEGV (11) on clobbered return address");
    }
    const clobRetHex = join(tmpDir, "clob-ret.hex");
    writeFileSync(clobRetHex, clobRetBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    const sp16 = join(tmpDir, "zero-ret-16.spec.json");
    const clobRetRes = runZero([
      "--experimental=prove", "prove",
      "--hex", clobRetHex, "--spec", sp16, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(clobRetRes.status, 1, `overwriting [rsp] before ret must REFUTE: ${clobRetRes.stdout}`);
    assert.equal((JSON.parse(clobRetRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // (3c) Positive: balanced `push rbx; xor eax, eax; pop rbx; ret` with `stack_bytes: 16` PROVES!
    const balHex = join(tmpDir, "bal-ret.hex");
    writeFileSync(balHex, "53 31 c0 5b c3\n", "utf8");
    const balRes = runZero([
      "--experimental=prove", "prove",
      "--hex", balHex, "--spec", sp16, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(balRes.status, 0, `balanced push/pop; ret must PROVE: ${balRes.stdout}`);
    assert.equal((JSON.parse(balRes.stdout) as { verdict: string }).verdict, "PROVED");

    // (3d) Out-of-span read under `--smt-only`: `movzx eax, byte [rdi]; xor eax, eax; ret` with len unbounded (can be 0) MUST REFUTE.
    const ptrSpec = join(tmpDir, "ptr-read.spec.json");
    writeFileSync(ptrSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }), "utf8");
    const oobReadHex = join(tmpDir, "oob-read.hex");
    writeFileSync(oobReadHex, "0f b6 07 31 c0 c3\n", "utf8");
    const oobReadRes = runZero([
      "--experimental=prove", "prove",
      "--hex", oobReadHex, "--spec", ptrSpec, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(oobReadRes.status, 1, `out-of-span read under --smt-only must REFUTE: ${oobReadRes.stdout}`);
    assert.equal((JSON.parse(oobReadRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // (3e) Write to read-only pointer under `--smt-only` MUST REFUTE.
    const roWriteHex = join(tmpDir, "ro-write.hex");
    writeFileSync(roWriteHex, "48 85 f6 74 03 c6 07 00 31 c0 c3\n", "utf8");
    const roWriteRes = runZero([
      "--experimental=prove", "prove",
      "--hex", roWriteHex, "--spec", ptrSpec, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(roWriteRes.status, 1, `write to read-only pointer under --smt-only must REFUTE: ${roWriteRes.stdout}`);
    assert.equal((JSON.parse(roWriteRes.stdout) as { verdict: string }).verdict, "REFUTED");

    // (3f) Positive: guarded in-span read `xor eax, eax; test rsi, rsi; jz +5; movzx eax, byte [rdi]; xor eax, eax; ret` PROVES!
    const okReadHex = join(tmpDir, "ok-read.hex");
    writeFileSync(okReadHex, "31 c0 48 85 f6 74 05 0f b6 07 31 c0 c3\n", "utf8");
    const okReadRes = runZero([
      "--experimental=prove", "prove",
      "--hex", okReadHex, "--spec", ptrSpec, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(okReadRes.status, 0, `guarded in-span read must PROVE: ${okReadRes.stdout}`);
    assert.equal((JSON.parse(okReadRes.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("smt-only and callee regressions: vpbroadcastb memory bounds, masked AVX-512 ops, and non-additive fold steps", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-vpb-mask-fold-"));
  try {
    // 1. `vpbroadcastb ymm0, byte [rdi]` out-of-span read under `--smt-only` must REFUTE; guarded read must PROVE.
    const ptrSpec = join(tmpDir, "ptr-read.spec.json");
    writeFileSync(ptrSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }), "utf8");

    const oobVpbHex = join(tmpDir, "vpb-oob.hex");
    writeFileSync(oobVpbHex, "c4 e2 7d 78 07 31 c0 c3\n", "utf8"); // vpbroadcastb ymm0, [rdi]; xor eax, eax; ret
    const oobVpbRes = runZero([
      "--experimental=prove", "prove",
      "--hex", oobVpbHex, "--spec", ptrSpec, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(oobVpbRes.status, 1, `out-of-span vpbroadcastb must REFUTE: ${oobVpbRes.stdout}`);
    assert.equal((JSON.parse(oobVpbRes.stdout) as { verdict: string }).verdict, "REFUTED");

    const okVpbHex = join(tmpDir, "vpb-ok.hex");
    writeFileSync(okVpbHex, "48 85 f6 74 05 c4 e2 7d 78 07 31 c0 c3\n", "utf8"); // test rsi,rsi; jz +5; vpbroadcastb ymm0,[rdi]; xor eax,eax; ret
    const okVpbRes = runZero([
      "--experimental=prove", "prove",
      "--hex", okVpbHex, "--spec", ptrSpec, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(okVpbRes.status, 0, `guarded vpbroadcastb must PROVE: ${okVpbRes.stdout}`);
    assert.equal((JSON.parse(okVpbRes.stdout) as { verdict: string }).verdict, "PROVED");

    // 2. Masked AVX-512 `vpcmpb`, `vpcmpub`, and `vpshufb` with k1..k7 must fail closed (`prove-unmodeled-insn`),
    //    and EVEX zero-masking must fail closed at decode (`prove-decode-failed`).
    const trivSpec = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }), null);
    assert.equal(trivSpec.ok, true);
    if (trivSpec.ok) {
      const maskedCases: { label: string; bytes: number[]; expectedCode: string }[] = [
        { label: "vpcmpb k1{k2}", bytes: [0x62, 0xf3, 0x7d, 0x4a, 0x3f, 0xc9, 0x00, 0x31, 0xc0, 0xc3], expectedCode: "prove-unmodeled-insn" },
        { label: "vpcmpub k1{k2}", bytes: [0x62, 0xf3, 0x7d, 0x4a, 0x3e, 0xc9, 0x00, 0x31, 0xc0, 0xc3], expectedCode: "prove-unmodeled-insn" },
        { label: "vpshufb zmm0{k2}", bytes: [0x62, 0xf2, 0x75, 0x4a, 0x00, 0xc2, 0x31, 0xc0, 0xc3], expectedCode: "prove-unmodeled-insn" },
        { label: "vpshufb zmm0{k2}{z}", bytes: [0x62, 0xf2, 0x75, 0xca, 0x00, 0xc2, 0x31, 0xc0, 0xc3], expectedCode: "prove-decode-failed" },
      ];
      for (const mc of maskedCases) {
        const em = emitX64ProofVcs(mc.bytes, trivSpec.spec, null);
        assert.equal(em.ok, false, `${mc.label} must fail closed`);
        if (!em.ok) {
          assert.equal(em.code, mc.expectedCode, `${mc.label} unexpected error code: ${em.code} (${em.message})`);
        }
      }
    }

    // 3. Callee fold adapter rejects non-additive steps whose increment depends on `acc` or on parameters:
    //    (3a) `step = acc + (acc + 1)` (`F(n) = 2^n - 1`, where `F(2) = 3 != F(1) + F(1)`).
    //         Callee proves standalone; caller invoking it via `--callee` must be refused (`prove-unverified-callee`).
    const dblCalleeBytes = [
      0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x0b,
      0x48, 0x01, 0xc0, 0x48, 0xff, 0xc0, 0x48, 0xff, 0xce, 0x75, 0xf5, 0xc3,
    ];
    const dblHex = join(tmpDir, "dbl-callee.hex");
    writeFileSync(dblHex, dblCalleeBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    const dblSpec = join(tmpDir, "dbl-callee.spec.json");
    const dblSpecObj = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      folds: [{
        name: "exp_fold",
        elem: "u8",
        ptr: "p",
        count: "len",
        init: { op: "lit", sort: "u64", v: 0 },
        step: {
          op: "add",
          a: { op: "acc" },
          b: { op: "add", a: { op: "acc" }, b: { op: "lit", sort: "u64", v: 1 } },
        },
      }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "fold_at", name: "exp_fold", index: { op: "param", name: "len" } } },
      ],
    };
    writeFileSync(dblSpec, JSON.stringify(dblSpecObj), "utf8");
    const dblHints = join(tmpDir, "dbl-callee.proof.json");
    writeFileSync(dblHints, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      invariants: [{
        offset: "0x7",
        expr: {
          op: "and",
          args: [
            { op: "mem_unchanged_all" },
            { op: "ugt", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "lit", sort: "u64", v: 0 } },
            { op: "ule", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "len" } },
            {
              op: "eq",
              a: { op: "reg", name: "rax", sort: "u64" },
              b: { op: "fold_at", name: "exp_fold", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi", sort: "u64" } } },
            },
          ],
        },
        ranking: { op: "reg", name: "rsi", sort: "u64" },
      }],
    }), "utf8");
    // Confirm callee itself proves cleanly standalone
    const dblSelf = runZero([
      "--experimental=prove", "prove",
      "--hex", dblHex, "--spec", dblSpec, "--hints", dblHints,
      "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(dblSelf.status, 0, `acc-dependent fold callee should prove standalone: ${dblSelf.stdout}`);
    assert.equal((JSON.parse(dblSelf.stdout) as { verdict: string }).verdict, "PROVED");

    // Caller at 0x40: `call 0x00; ret` (`e8 bb ff ff ff c3`), with `stack_bytes: 136`.
    const linkedDbl = join(tmpDir, "linked-dbl.hex");
    writeFileSync(
      linkedDbl,
      `00000: ${dblCalleeBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n00040: e8 bb ff ff ff c3\n`,
      "utf8",
    );
    const dblCallerSpec = join(tmpDir, "dbl-caller.spec.json");
    writeFileSync(dblCallerSpec, JSON.stringify({ ...dblSpecObj, stack_bytes: 136 }), "utf8");
    const dblCallerRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedDbl, "--offset", "0x40", "--length", "6",
      "--spec", dblCallerSpec, "--smt-only",
      "--callee", `-0x40:${dblHex}:${dblSpec}:${dblHints}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(dblCallerRes.status, 1, `non-additive acc-dependent fold callee must be refused: ${dblCallerRes.stdout}`);
    assert.equal((JSON.parse(dblCallerRes.stdout) as { code: string }).code, "prove-unverified-callee");

    //    (3b) Parameter-dependent increment: `step = acc + zext(u64, param("k"))` must also be refused.
    //         Callee: `xor eax, eax; test rsi, rsi; jz +10; movzx rcx, dl; add rax, rcx; dec rsi; jnz -10; ret`
    const paramCalleeBytes = [
      0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x0a,
      0x48, 0x0f, 0xb6, 0xca, 0x48, 0x01, 0xc8, 0x48, 0xff, 0xce, 0x75, 0xf6, 0xc3,
    ];
    const paramHex = join(tmpDir, "param-callee.hex");
    writeFileSync(paramHex, paramCalleeBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    const paramSpecObj = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
        { name: "k", kind: "int", sort: "u8" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      folds: [{
        name: "k_fold",
        elem: "u8",
        ptr: "p",
        count: "len",
        init: { op: "lit", sort: "u64", v: 0 },
        step: {
          op: "add",
          a: { op: "acc" },
          b: { op: "zext", target: "u64", x: { op: "param", name: "k" } },
        },
      }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "fold_at", name: "k_fold", index: { op: "param", name: "len" } } },
      ],
    };
    const paramSpec = join(tmpDir, "param-callee.spec.json");
    writeFileSync(paramSpec, JSON.stringify(paramSpecObj), "utf8");
    const paramHints = join(tmpDir, "param-callee.proof.json");
    writeFileSync(paramHints, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      invariants: [{
        offset: "0x7",
        expr: {
          op: "and",
          args: [
            { op: "mem_unchanged_all" },
            { op: "ugt", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "lit", sort: "u64", v: 0 } },
            { op: "ule", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "len" } },
            {
              op: "eq",
              a: { op: "reg", name: "rax", sort: "u64" },
              b: { op: "fold_at", name: "k_fold", index: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "rsi", sort: "u64" } } },
            },
          ],
        },
        ranking: { op: "reg", name: "rsi", sort: "u64" },
      }],
    }), "utf8");
    const linkedParam = join(tmpDir, "linked-param.hex");
    writeFileSync(
      linkedParam,
      `00000: ${paramCalleeBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n00040: e8 bb ff ff ff c3\n`,
      "utf8",
    );
    const paramCallerSpec = join(tmpDir, "param-caller.spec.json");
    writeFileSync(paramCallerSpec, JSON.stringify({ ...paramSpecObj, stack_bytes: 136 }), "utf8");
    const paramCallerRes = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedParam, "--offset", "0x40", "--length", "6",
      "--spec", paramCallerSpec, "--smt-only",
      "--callee", `-0x40:${paramHex}:${paramSpec}:${paramHints}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(paramCallerRes.status, 1, `param-dependent fold callee must be refused: ${paramCallerRes.stdout}`);
    assert.equal((JSON.parse(paramCallerRes.stdout) as { code: string }).code, "prove-unverified-callee");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("verified callees: callee pointer read/write spans must stay inside caller regions", (t) => {
  if (!resolveSolver("z3").ok) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") assert.fail("z3 required by ZERO_REQUIRE_Z3=1");
    t.skip("z3 not found on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-callee-bounds-"));
  try {
    const scalarRaw = readFixture("0grep-count_lf_scalar.hex");
    const scalarSpec = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as {
      schema: string;
      params: Record<string, unknown>[];
      returns: Record<string, unknown>[];
      requires: Record<string, unknown>[];
      ensures: Record<string, unknown>[];
      folds?: Record<string, unknown>[];
      stack_bytes?: number;
    };
    const scalarHints = JSON.parse(readFixture("0grep-count_lf_scalar.x86_64.proof.json")) as {
      schema: string;
      target: string;
      reg_bindings: Record<string, string>;
      ret_bindings: Record<string, string>;
      invariants: Record<string, unknown>[];
    };
    const linkedHex = join(tmpDir, "linked.hex");
    writeFileSync(linkedHex, `${scalarRaw}\n00020: e8 db ff ff ff 31 c0 c3\n`, "utf8");

    const runCalleeCase = (
      label: string,
      calleeAux: { access: "read" | "write" | "readwrite"; fixed_span: number },
      callerAux: { access: "read" | "write" | "readwrite"; fixed_span: number },
      extraCallerReq: Record<string, unknown>[] = [],
    ) => {
      const cSpec = structuredClone(scalarSpec);
      cSpec.params.push({ name: "aux", kind: "ptr", elem: "u8", ...calleeAux, nullable: false });
      const cHints = structuredClone(scalarHints);
      cHints.reg_bindings.aux = "r8";
      const cSpecPath = join(tmpDir, `${label}_c.spec.json`);
      const cHintsPath = join(tmpDir, `${label}_c.proof.json`);
      writeFileSync(cSpecPath, JSON.stringify(cSpec), "utf8");
      writeFileSync(cHintsPath, JSON.stringify(cHints), "utf8");

      const mSpec = structuredClone(scalarSpec);
      mSpec.params.push({ name: "aux", kind: "ptr", elem: "u8", ...callerAux, nullable: false });
      mSpec.requires.push(...extraCallerReq);
      mSpec.stack_bytes = 16;
      mSpec.ensures = [{ op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } }];
      const mHints = {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", len: "rsi", aux: "r8" },
        ret_bindings: { count: "rax" },
        invariants: [],
      };
      const mSpecPath = join(tmpDir, `${label}_m.spec.json`);
      const mHintsPath = join(tmpDir, `${label}_m.proof.json`);
      writeFileSync(mSpecPath, JSON.stringify(mSpec), "utf8");
      writeFileSync(mHintsPath, JSON.stringify(mHints), "utf8");

      return runZero([
        "--experimental=prove", "prove",
        "--hex", linkedHex, "--offset", "0x20", "--length", "8",
        "--spec", mSpecPath, "--hints", mHintsPath, "--smt-only",
        "--callee", `-0x20:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${cSpecPath}:${cHintsPath}`,
        "--solver", "z3", "--timeout-ms", "15000",
      ]);
    };

    // Callee claims write access to [r8, r8+64), while caller only has read access -> MUST REFUTE.
    const writeOnReadOnly = runCalleeCase(
      "write-on-ro",
      { access: "write", fixed_span: 64 },
      { access: "read", fixed_span: 64 },
    );
    assert.equal(writeOnReadOnly.status, 1, `callee write on caller read-only pointer must refute: ${writeOnReadOnly.stdout}`);
    assert.equal((JSON.parse(writeOnReadOnly.stdout) as { verdict: string }).verdict, "REFUTED");

    // Callee claims read access to [r8, r8+64), while caller only grants [r8, r8+16) -> MUST REFUTE.
    const readPastSpan = runCalleeCase(
      "read-past-span",
      { access: "read", fixed_span: 64 },
      { access: "read", fixed_span: 16 },
      [{ op: "uge", a: { op: "add", a: { op: "param", name: "aux" }, b: { op: "lit", sort: "u64", v: 64 } }, b: { op: "param", name: "aux" } }],
    );
    assert.equal(readPastSpan.status, 1, `callee read past caller span must refute: ${readPastSpan.stdout}`);
    assert.equal((JSON.parse(readPastSpan.stdout) as { verdict: string }).verdict, "REFUTED");

    // Positive control: caller grants readwrite [r8, r8+64) -> PROVED.
    const validContained = runCalleeCase(
      "contained-rw",
      { access: "write", fixed_span: 64 },
      { access: "readwrite", fixed_span: 64 },
    );
    assert.equal(validContained.status, 0, `contained callee readwrite span must prove: ${validContained.stdout}`);
    assert.equal((JSON.parse(validContained.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("mask range summaries: 32-bit truncation and narrowed TEST do not inherit 64-bit summaries", (t) => {
  if (!resolveSolver("z3").ok) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") assert.fail("z3 required by ZERO_REQUIRE_Z3=1");
    t.skip("z3 not found on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-mask-trunc-"));
  try {
    const specPath = join(tmpDir, "has-nul-64.spec.json");
    const hintsPath = join(tmpDir, "has-nul-64.proof.json");
    writeFileSync(specPath, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 64, nullable: false }],
      returns: [{ name: "found", sort: "u8" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "ne", a: { op: "result", name: "found" }, b: { op: "lit", sort: "u8", v: 0 } },
          b: {
            op: "exists_u64",
            var: "i",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 64 },
            body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "i" } }, b: { op: "lit", sort: "u8", v: 0 } },
          },
        },
      ],
    }), "utf8");
    writeFileSync(hintsPath, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi" },
      ret_bindings: { found: "al" },
      invariants: [],
    }), "utf8");

    // (a) `vpcmpeqb k1, zmm0, [rdi]; kmovq rax, k1; test eax, eax; setnz al; ret` -> only checks low 32 lanes, MUST REFUTE.
    const testEaxHex = join(tmpDir, "test-eax.hex");
    writeFileSync(testEaxHex, "0000: 62 f1 7d 48 ef c0 62 f1 7d 48 74 0f c4 e1 fb 93 c1 85 c0 0f 95 c0 c3\n", "utf8");
    const rTestEax = runZero([
      "--experimental=prove", "prove",
      "--hex", testEaxHex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rTestEax.status, 1, `32-bit test eax, eax on 64-bit mask must refute: ${rTestEax.stdout}`);
    assert.equal((JSON.parse(rTestEax.stdout) as { verdict: string }).verdict, "REFUTED");

    // (b) `vpcmpeqb k1, zmm0, [rdi]; kmovq rax, k1; mov edx, eax; test rdx, rdx; setnz al; ret` -> truncated to 32 lanes, MUST REFUTE.
    const mov32Hex = join(tmpDir, "mov32-test-rdx.hex");
    writeFileSync(mov32Hex, "0000: 62 f1 7d 48 ef c0 62 f1 7d 48 74 0f c4 e1 fb 93 c1 89 c2 48 85 d2 0f 95 c0 c3\n", "utf8");
    const rMov32 = runZero([
      "--experimental=prove", "prove",
      "--hex", mov32Hex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rMov32.status, 1, `32-bit mov truncation before test rdx, rdx must refute: ${rMov32.stdout}`);
    assert.equal((JSON.parse(rMov32.stdout) as { verdict: string }).verdict, "REFUTED");

    // (c) Positive control: full 64-bit `test rax, rax` checks all 64 lanes -> PROVED.
    const testRaxHex = join(tmpDir, "test-rax.hex");
    writeFileSync(testRaxHex, "0000: 62 f1 7d 48 ef c0 62 f1 7d 48 74 0f c4 e1 fb 93 c1 48 85 c0 0f 95 c0 c3\n", "utf8");
    const rTestRax = runZero([
      "--experimental=prove", "prove",
      "--hex", testRaxHex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rTestRax.status, 0, `full 64-bit test rax, rax must prove: ${rTestRax.stdout}`);
    assert.equal((JSON.parse(rTestRax.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("vector equality summaries: EVEX zero-compare invalidates OR-transformed ranges", (t) => {
  if (!resolveSolver("z3").ok) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") assert.fail("z3 required by ZERO_REQUIRE_Z3=1");
    t.skip("z3 not found on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-or-zero-cmp-"));
  try {
    const specPath = join(tmpDir, "has-nul-64.spec.json");
    const hintsPath = join(tmpDir, "has-nul-64.proof.json");
    writeFileSync(specPath, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 64, nullable: false }],
      returns: [{ name: "found", sort: "u8" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "ne", a: { op: "result", name: "found" }, b: { op: "lit", sort: "u8", v: 0 } },
          b: {
            op: "exists_u64",
            var: "i",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 64 },
            body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "i" } }, b: { op: "lit", sort: "u8", v: 0 } },
          },
        },
      ],
    }), "utf8");
    writeFileSync(hintsPath, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi" },
      ret_bindings: { found: "al" },
      invariants: [],
    }), "utf8");

    // (a) `mov eax, 0x20; vpbroadcastb zmm1, eax; vpord zmm2, zmm1, [rdi]; vpxord zmm0, zmm0, zmm0; vpcmpeqb k1, zmm2, zmm0; kortestq k1, k1; setnz al; ret`
    //     ORing 0x20 guarantees no lane equals 0, so `found` is always 0 -> MUST REFUTE.
    const orCmpHex = join(tmpDir, "vpord-zero-cmp.hex");
    writeFileSync(
      orCmpHex,
      "0000: b8 20 00 00 00 62 f2 7d 48 7a c8 62 f1 75 48 eb 17 62 f1 7d 48 ef c0 62 f1 6d 48 74 c8 c4 e1 f8 98 c9 0f 95 c0 c3\n",
      "utf8",
    );
    const rOrCmp = runZero([
      "--experimental=prove", "prove",
      "--hex", orCmpHex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rOrCmp.status, 1, `EVEX zero-compare after vpord must refute: ${rOrCmp.stdout}`);
    assert.equal((JSON.parse(rOrCmp.stdout) as { verdict: string }).verdict, "REFUTED");

    // (b) Positive control: raw `vmovdqu64 zmm2, [rdi]; vpxord zmm0, zmm0, zmm0; vpcmpeqb k1, zmm2, zmm0; kortestq k1, k1; setnz al; ret` -> PROVED.
    const rawCmpHex = join(tmpDir, "raw-zero-cmp.hex");
    writeFileSync(
      rawCmpHex,
      "0000: 62 f1 fe 48 6f 17 62 f1 7d 48 ef c0 62 f1 6d 48 74 c8 c4 e1 f8 98 c9 0f 95 c0 c3\n",
      "utf8",
    );
    const rRawCmp = runZero([
      "--experimental=prove", "prove",
      "--hex", rawCmpHex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rRawCmp.status, 0, `raw zero-compare via kortestq must prove: ${rRawCmp.stdout}`);
    assert.equal((JSON.parse(rRawCmp.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("vector AND summaries: reject OR-aggregated comparison ranges across windows", (t) => {
  if (!resolveSolver("z3").ok) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") assert.fail("z3 required by ZERO_REQUIRE_Z3=1");
    t.skip("z3 not found on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-and-of-or-"));
  try {
    const specPath = join(tmpDir, "has-ab-64.spec.json");
    const hintsPath = join(tmpDir, "has-ab-64.proof.json");
    writeFileSync(specPath, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 65, nullable: false }],
      returns: [{ name: "found", sort: "u8" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "ne", a: { op: "result", name: "found" }, b: { op: "lit", sort: "u8", v: 0 } },
          b: {
            op: "exists_u64",
            var: "i",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 64 },
            body: {
              op: "and",
              args: [
                { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "i" } }, b: { op: "lit", sort: "u8", v: 0x61 } },
                {
                  op: "eq",
                  a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "add", a: { op: "var", name: "i" }, b: { op: "lit", sort: "u64", v: 1 } } },
                  b: { op: "lit", sort: "u8", v: 0x62 },
                },
              ],
            },
          },
        },
      ],
    }), "utf8");
    writeFileSync(hintsPath, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi" },
      ret_bindings: { found: "al" },
      invariants: [],
    }), "utf8");

    // (a) Buggy AND-of-ORs: OR two 32B windows for 'a', OR two 32B windows for 'b', then vpand.
    //     False positive on cross-window matches (e.g. p[0]='a', p[33]='b') -> MUST REFUTE.
    const andOfOrHex = join(tmpDir, "and-of-or.hex");
    writeFileSync(
      andOfOrHex,
      "0000: b8 61 00 00 00 c5 f9 6e c0 c4 e2 7d 78 c0 b8 62 00 00 00 c5 f9 6e c8 c4 e2 7d 78 c9 c5 fd 74 17 c5 fd 74 5f 20 c5 ed eb d3 c5 f5 74 67 01 c5 f5 74 6f 21 c5 dd eb e5 c5 ed db d4 c5 fd d7 c2 85 c0 0f 95 c0 c5 f8 77 c3\n",
      "utf8",
    );
    const rBad = runZero([
      "--experimental=prove", "prove",
      "--hex", andOfOrHex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rBad.status, 1, `vpand of OR-aggregated ranges must refute: ${rBad.stdout}`);
    assert.equal((JSON.parse(rBad.stdout) as { verdict: string }).verdict, "REFUTED");

    // (b) Positive control: lane-exact vpand per 32B window first, then vpor across windows -> PROVED.
    const orOfAndHex = join(tmpDir, "or-of-and.hex");
    writeFileSync(
      orOfAndHex,
      "0000: b8 61 00 00 00 c5 f9 6e c0 c4 e2 7d 78 c0 b8 62 00 00 00 c5 f9 6e c8 c4 e2 7d 78 c9 c5 fd 74 17 c5 f5 74 67 01 c5 ed db d4 c5 fd 74 5f 20 c5 f5 74 6f 21 c5 e5 db dd c5 ed eb d3 c5 fd d7 c2 85 c0 0f 95 c0 c5 f8 77 c3\n",
      "utf8",
    );
    const rGood = runZero([
      "--experimental=prove", "prove",
      "--hex", orOfAndHex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rGood.status, 0, `vpor of lane-exact vpand ranges must prove: ${rGood.stdout}`);
    assert.equal((JSON.parse(rGood.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SIMD comparison summaries: 128-bit mask extraction after 256-bit compare must not reuse 32-byte range", (t) => {
  if (!resolveSolver("z3").ok) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") assert.fail("z3 required by ZERO_REQUIRE_Z3=1");
    t.skip("z3 not found on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-simd-width-"));
  try {
    const specPath = join(tmpDir, "has-nul-32.spec.json");
    const hintsPath = join(tmpDir, "has-nul-32.proof.json");
    writeFileSync(specPath, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 32, nullable: false }],
      returns: [{ name: "found", sort: "u8" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "ne", a: { op: "result", name: "found" }, b: { op: "lit", sort: "u8", v: 0 } },
          b: {
            op: "exists_u64",
            var: "i",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 32 },
            body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "i" } }, b: { op: "lit", sort: "u8", v: 0 } },
          },
        },
      ],
    }), "utf8");
    writeFileSync(hintsPath, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi" },
      ret_bindings: { found: "al" },
      invariants: [],
    }), "utf8");

    // (a) `vpxor ymm1, ymm1, ymm1; vpcmpeqb ymm0, ymm1, [rdi]; vpmovmskb eax, xmm0; test eax, eax; setnz al; vzeroupper; ret`
    //     Extracts only the low 16 bytes -> MUST REFUTE.
    const vpmov128Hex = join(tmpDir, "vpmovmskb-128.hex");
    writeFileSync(vpmov128Hex, "0000: c5 f5 ef c9 c5 f5 74 07 c5 f9 d7 c0 85 c0 0f 95 c0 c5 f8 77 c3\n", "utf8");
    const rVpmov128 = runZero([
      "--experimental=prove", "prove",
      "--hex", vpmov128Hex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rVpmov128.status, 1, `128-bit vpmovmskb after 256-bit vpcmpeqb must refute: ${rVpmov128.stdout}`);
    assert.equal((JSON.parse(rVpmov128.stdout) as { verdict: string }).verdict, "REFUTED");

    // (b) `vpxor ymm1, ymm1, ymm1; vpcmpeqb ymm0, ymm1, [rdi]; pmovmskb eax, xmm0; test eax, eax; setnz al; vzeroupper; ret`
    //     Legacy SSE2 128-bit mask extraction after 256-bit compare -> MUST REFUTE.
    const pmov128Hex = join(tmpDir, "pmovmskb-128.hex");
    writeFileSync(pmov128Hex, "0000: c5 f5 ef c9 c5 f5 74 07 66 0f d7 c0 85 c0 0f 95 c0 c5 f8 77 c3\n", "utf8");
    const rPmov128 = runZero([
      "--experimental=prove", "prove",
      "--hex", pmov128Hex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rPmov128.status, 1, `128-bit pmovmskb after 256-bit vpcmpeqb must refute: ${rPmov128.stdout}`);
    assert.equal((JSON.parse(rPmov128.stdout) as { verdict: string }).verdict, "REFUTED");

    // (c) Positive control: 256-bit `vpmovmskb eax, ymm0` extracts all 32 lanes -> PROVED.
    const vpmov256Hex = join(tmpDir, "vpmovmskb-256.hex");
    writeFileSync(vpmov256Hex, "0000: c5 f5 ef c9 c5 f5 74 07 c5 fd d7 c0 85 c0 0f 95 c0 c5 f8 77 c3\n", "utf8");
    const rVpmov256 = runZero([
      "--experimental=prove", "prove",
      "--hex", vpmov256Hex, "--spec", specPath, "--hints", hintsPath, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rVpmov256.status, 0, `256-bit vpmovmskb after 256-bit vpcmpeqb must prove: ${rVpmov256.stdout}`);
    assert.equal((JSON.parse(rVpmov256.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("reduction canonicalizer: memoizes repeated self-additions and caps expansion size fail-closed", () => {
  // (a) 40-step self-addition DAG in orig linear SSA defs: exponential without memoization,
  //     linear and fast (< 1s) with memoization.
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

  // (b) 35-step non-linear self-duplicating fresh-def DAG in a part must fail closed on size cap without hanging.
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

  // (c) Mutual cycle in orig linear defs must terminate quickly without exponential recursion.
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

test("nullable pointer bounds: null callee args are not vacuously in-region and callees must guard null dereferences", (t) => {
  if (!resolveSolver("z3").ok) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") assert.fail("z3 required by ZERO_REQUIRE_Z3=1");
    t.skip("z3 not found on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-nullable-ptr-"));
  try {
    // (a) Callee with nullable write pointer that dereferences [rdi] without checking rdi != 0.
    //     Caller has no write regions and passes rdi = 0. Both callee and caller MUST REFUTE.
    const badCalleeHex = join(tmpDir, "bad-callee.hex");
    // `mov qword ptr [rdi], 0; xor eax, eax; ret`
    writeFileSync(badCalleeHex, "0000: 48 c7 07 00 00 00 00 31 c0 c3\n", "utf8");
    const badCalleeSpec = join(tmpDir, "bad-callee.spec.json");
    writeFileSync(badCalleeSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "out", kind: "ptr", elem: "u8", access: "write", fixed_span: 8, nullable: true }],
      returns: [{ name: "rc", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }), "utf8");
    const badCalleeHints = join(tmpDir, "bad-callee.proof.json");
    writeFileSync(badCalleeHints, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { out: "rdi" },
      ret_bindings: { rc: "rax" },
      invariants: [],
    }), "utf8");

    const rBadCallee = runZero([
      "--experimental=prove", "prove",
      "--hex", badCalleeHex, "--spec", badCalleeSpec, "--hints", badCalleeHints, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rBadCallee.status, 1, `unguarded write to nullable pointer must refute: ${rBadCallee.stdout}`);
    assert.equal((JSON.parse(rBadCallee.stdout) as { verdict: string }).verdict, "REFUTED");

    // (b) Safe callee that checks `test rdi, rdi; jz zero; movzx eax, byte ptr [rdi]; ret; zero: xor eax, eax; ret`.
    const safeCalleeHex = join(tmpDir, "safe-callee.hex");
    writeFileSync(safeCalleeHex, "0000: 48 85 ff 74 04 0f b6 07 c3 31 c0 c3\n", "utf8");
    const safeCalleeSpec = join(tmpDir, "safe-callee.spec.json");
    writeFileSync(safeCalleeSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1, nullable: true }],
      returns: [{ name: "val", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "ule", a: { op: "result", name: "val" }, b: { op: "lit", sort: "u64", v: 255 } },
      ],
    }), "utf8");
    const safeCalleeHints = join(tmpDir, "safe-callee.proof.json");
    writeFileSync(safeCalleeHints, JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi" },
      ret_bindings: { val: "rax" },
      invariants: [],
    }), "utf8");

    // Safe callee itself proves cleanly because dereference is guarded by `rdi != 0`.
    const rSafeCallee = runZero([
      "--experimental=prove", "prove",
      "--hex", safeCalleeHex, "--spec", safeCalleeSpec, "--hints", safeCalleeHints, "--smt-only",
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rSafeCallee.status, 0, `null-guarded read of nullable pointer must prove: ${rSafeCallee.stdout}`);
    assert.equal((JSON.parse(rSafeCallee.stdout) as { verdict: string }).verdict, "PROVED");

    // (c) Caller with no write regions passes r8 = 0 to a callee whose `aux` pointer is
    //     `nullable: true` with `access: "write", fixed_span: 8` -> MUST REFUTE (null is not vacuously in-region).
    const scalarRaw = readFixture("0grep-count_lf_scalar.hex").trimEnd();
    const scalarSpec = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as {
      schema: string;
      params: Record<string, unknown>[];
      returns: Record<string, unknown>[];
      requires: Record<string, unknown>[];
      ensures: Record<string, unknown>[];
      folds?: Record<string, unknown>[];
      stack_bytes?: number;
    };
    const scalarHints = JSON.parse(readFixture("0grep-count_lf_scalar.x86_64.proof.json")) as {
      schema: string;
      target: string;
      reg_bindings: Record<string, string>;
      ret_bindings: Record<string, string>;
      invariants: Record<string, unknown>[];
    };
    const cSpec = structuredClone(scalarSpec);
    cSpec.params.push({ name: "aux", kind: "ptr", elem: "u8", access: "write", fixed_span: 8, nullable: true });
    const cHints = structuredClone(scalarHints);
    cHints.reg_bindings.aux = "r8";
    const cSpecPath = join(tmpDir, "nullable_callee.spec.json");
    const cHintsPath = join(tmpDir, "nullable_callee.proof.json");
    writeFileSync(cSpecPath, JSON.stringify(cSpec), "utf8");
    writeFileSync(cHintsPath, JSON.stringify(cHints), "utf8");

    // 0x20: `xor r8d, r8d; call 0x00; xor eax, eax; ret` (11B)
    const linkedNullHex = join(tmpDir, "linked-null-call.hex");
    writeFileSync(linkedNullHex, `${scalarRaw}\n00020: 45 31 c0 e8 d8 ff ff ff 31 c0 c3\n`, "utf8");
    const callerNullSpec = structuredClone(scalarSpec);
    callerNullSpec.stack_bytes = 16;
    callerNullSpec.ensures = [{ op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } }];
    const callerNullHints = {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi", len: "rsi" },
      ret_bindings: { count: "rax" },
      invariants: [],
    };
    const callerNullSpecPath = join(tmpDir, "caller-null.spec.json");
    const callerNullHintsPath = join(tmpDir, "caller-null.proof.json");
    writeFileSync(callerNullSpecPath, JSON.stringify(callerNullSpec), "utf8");
    writeFileSync(callerNullHintsPath, JSON.stringify(callerNullHints), "utf8");

    const rCallerNull = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedNullHex, "--offset", "0x20", "--length", "11",
      "--spec", callerNullSpecPath, "--hints", callerNullHintsPath, "--smt-only",
      "--callee", `-0x20:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${cSpecPath}:${cHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rCallerNull.status, 1, `passing null to nullable callee without caller write region must refute: ${rCallerNull.stdout}`);
    assert.equal((JSON.parse(rCallerNull.stdout) as { verdict: string }).verdict, "REFUTED");

    // (d) Positive control: caller with a valid non-null write region forwards r8 to the nullable callee -> PROVED.
    const linkedValidHex = join(tmpDir, "linked-valid-call.hex");
    writeFileSync(linkedValidHex, `${scalarRaw}\n00020: e8 db ff ff ff 31 c0 c3\n`, "utf8");
    const callerValidSpec = structuredClone(scalarSpec);
    callerValidSpec.params.push({ name: "aux", kind: "ptr", elem: "u8", access: "write", fixed_span: 8, nullable: false });
    callerValidSpec.stack_bytes = 16;
    callerValidSpec.ensures = [{ op: "eq", a: { op: "result", name: "count" }, b: { op: "lit", sort: "u64", v: 0 } }];
    const callerValidHints = {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { p: "rdi", len: "rsi", aux: "r8" },
      ret_bindings: { count: "rax" },
      invariants: [],
    };
    const callerValidSpecPath = join(tmpDir, "caller-valid.spec.json");
    const callerValidHintsPath = join(tmpDir, "caller-valid.proof.json");
    writeFileSync(callerValidSpecPath, JSON.stringify(callerValidSpec), "utf8");
    writeFileSync(callerValidHintsPath, JSON.stringify(callerValidHints), "utf8");

    const rCallerValid = runZero([
      "--experimental=prove", "prove",
      "--hex", linkedValidHex, "--offset", "0x20", "--length", "8",
      "--spec", callerValidSpecPath, "--hints", callerValidHintsPath, "--smt-only",
      "--callee", `-0x20:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${cSpecPath}:${cHintsPath}`,
      "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(rCallerValid.status, 0, `valid in-region pointer passed to nullable callee must prove: ${rCallerValid.stdout}`);
    assert.equal((JSON.parse(rCallerValid.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("callee soundness: the summary sees the pushed return address, and an input may not span the slot", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-callee-push-"));
  try {
    const scalarRaw = readFixture("0grep-count_lf_scalar.hex")
      .replace(/[#;][^\n]*/g, "")
      .replace(/[0-9a-fA-F]+:/g, "")
      .trim()
      .replace(/\s+/g, " ");
    const scalarBytes = scalarRaw.split(" ").map((x) => parseInt(x, 16));

    // Caller at 0x40 forwards its own (p, len) to `count_lf_scalar` at 0x02: `call 0x02; ret`
    // (rel32 = -0x43). The callee is also handed a writable span in r8, so the call is only sound
    // if the pushed return address is modeled and the output can never reach it.
    const caller = [0xe8, 0xbd, 0xff, 0xff, 0xff, 0xc3];
    const linked = join(tmpDir, "linked-push.hex");
    writeFileSync(
      linked,
      `00000: eb 3e ${scalarRaw}\n00040: ${caller.map((b) => b.toString(16).padStart(2, "0")).join(" ")}\n`,
      "utf8",
    );
    const callerSpec = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as {
      params: Record<string, unknown>[];
      stack_bytes?: number;
    };
    callerSpec.params.push({ name: "aux", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8, nullable: false });
    callerSpec.stack_bytes = 16;
    const calleeSpec = JSON.parse(readFixture("0grep-count_lf_scalar.spec.json")) as { params: Record<string, unknown>[] };
    calleeSpec.params.push({ name: "aux", kind: "ptr", elem: "u8", access: "write", fixed_span: 8, nullable: false });
    const calleeSpecPath = join(tmpDir, "callee-push.spec.json");
    writeFileSync(calleeSpecPath, JSON.stringify(calleeSpec), "utf8");
    const calleeHints = JSON.parse(readFixture("0grep-count_lf_scalar.x86_64.proof.json")) as {
      reg_bindings: Record<string, string>;
    };
    calleeHints.reg_bindings.aux = "r8";
    const calleeHintsPath = join(tmpDir, "callee-push.proof.json");
    writeFileSync(calleeHintsPath, JSON.stringify(calleeHints), "utf8");
    const callerSpecPath = join(tmpDir, "caller-push.spec.json");
    writeFileSync(callerSpecPath, JSON.stringify(callerSpec), "utf8");
    const callerHintsPath = join(tmpDir, "caller-push.proof.json");
    writeFileSync(
      callerHintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", len: "rsi", aux: "r8" },
        ret_bindings: { count: "rax" },
        invariants: [],
      }),
      "utf8",
    );

    const smtDir = mkdtempSync(join(tmpdir(), "zl-callee-push-smt-"));
    const emitted = runZero([
      "--experimental=prove", "prove",
      "--hex", linked, "--offset", "0x40", "--length", String(caller.length),
      "--spec", callerSpecPath, "--hints", callerHintsPath, "--smt-only",
      "--callee", `-0x3e:${join(FIXTURES, "0grep-count_lf_scalar.hex")}:${calleeSpecPath}:${calleeHintsPath}`,
      "--solver", "none", "--emit-smt2", smtDir,
    ]);
    assert.equal(emitted.status, 0, `emit must succeed: ${emitted.stdout}${emitted.stderr}`);

    // The post-call model writes the 8-byte return address at [rsp - 8, rsp) from an uninterpreted
    // 64-bit constant, so the callee's guarantees cannot be read as claims about the caller's own
    // bytes there.
    const post = readFileSync(join(smtDir, "vc_entry_0_ret.smt2"), "utf8");
    assert.match(post, /\(declare-const ra_\d+ \(_ BitVec 64\)\)/);
    assert.ok(
      post.includes("(store") && post.includes("(bvsub s0_rsp #x0000000000000008) ((_ extract 7 0) ra_"),
      "the call must push the return address at [rsp - 8, rsp) before the summary applies",
    );

    // The pre-call obligations refuse a callee output span that may cover the return-address slot.
    const precall = readFileSync(join(smtDir, "vc_entry_precall_0.smt2"), "utf8");
    assert.ok(
      precall.includes("(bvule (bvadd s0_r8 #x0000000000000008) (bvsub s0_rsp #x0000000000000008))") &&
        precall.includes("(bvuge s0_r8 s0_rsp)"),
      "a callee output that may span the return-address slot must be refused",
    );
    assert.equal((JSON.parse(emitted.stdout) as { verdict: string }).verdict, "EMITTED");
    rmSync(smtDir, { recursive: true, force: true });
    assert.ok(scalarBytes.length > 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("vmovq: the 64-bit VEX form moves eight bytes, so a 32-bit-truncating postcondition refutes", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-vmovq-"));
  try {
    // `vmovq xmm0, rdi; vmovq rax, xmm0; ret` (VEX.W=1 in both forms).
    const hex = join(tmpDir, "vmovq.hex");
    writeFileSync(hex, "c4 e1 f9 6e c7 c4 e1 f9 7e c0 c3\n", "utf8");
    const hints = join(tmpDir, "vmovq.proof.json");
    writeFileSync(
      hints,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { n: "rdi" },
        ret_bindings: { res: "rax" },
        invariants: [],
      }),
      "utf8",
    );
    const specFor = (ensures: unknown[]): string => {
      const p = join(tmpDir, `vmovq-${String(ensures.length)}-${String(Math.random()).slice(2)}.spec.json`);
      writeFileSync(
        p,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "n", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures,
        }),
        "utf8",
      );
      return p;
    };

    // (a) Truncating the 64-bit source to 32 bits is false: the whole qword moves.
    const truncated = runZero([
      "--experimental=prove", "prove", "--hex", hex, "--spec",
      specFor([
        {
          op: "eq",
          a: { op: "result", name: "res" },
          b: { op: "bitand", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 4294967295 } },
        },
      ]),
      "--hints", hints, "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(truncated.status, 1, `a 32-bit-truncating postcondition must REFUTE: ${truncated.stdout}`);
    assert.equal((JSON.parse(truncated.stdout) as { verdict: string }).verdict, "REFUTED");

    // (b) Positive control: the same routine returns its whole 64-bit argument.
    const identity = runZero([
      "--experimental=prove", "prove", "--hex", hex, "--spec",
      specFor([{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "n" } }]),
      "--hints", hints, "--smt-only", "--solver", "z3", "--timeout-ms", "15000",
    ]);
    assert.equal(identity.status, 0, `the 64-bit form must move all eight bytes: ${identity.stdout}`);
    assert.equal((JSON.parse(identity.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("empty pointer inputs stay in the proof domain: a routine that misbehaves only on an empty input refutes", () => {
  const hasZ3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
  if (!hasZ3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-empty-input-"));
  try {
    // `test rsi,rsi; jnz normal; lea rax,[rsp-8]; cmp rdi,rax; je wrong; xor eax,eax; ret;
    //  normal: xor eax,eax; ret; wrong: mov eax,1; ret`
    // The result is 1 only when `len == 0` and `p` is eight bytes below `rsp`, the one input a
    // disjointness assumption without a zero-length exception rules out.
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
