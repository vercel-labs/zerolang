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
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  evaluateCasesJson,
  formatSpecInfix,
  parseAndValidateSpec,
} from "../../src/experimental/prove/index.ts";
import { ROOT, cli } from "../harness.ts";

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
