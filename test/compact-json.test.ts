import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runCli } from "./harness.ts";

const GOOD_LEAF_HEX = "31c04885f6741131d20fb60c174801c848ffc24839f272f1c3";

test("verify-leaf --compact emits single-line summary JSON on pass and actionable refusal fields on failure", () => {
  const fullPass = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX]);
  const compactPass = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX, "--compact"]);
  assert.equal(fullPass.status, 0);
  assert.equal(compactPass.status, 0);
  assert.equal(compactPass.stdout.trimEnd().includes("\n"), false);
  assert.ok(compactPass.stdout.length * 5 < fullPass.stdout.length, "compact pass is much smaller");
  const passObj = JSON.parse(compactPass.stdout) as {
    ok: boolean;
    code: string;
    bytes: number;
    profile: string;
    instructions: number;
  };
  assert.equal(passObj.ok, true);
  assert.equal(passObj.code, "verified");
  assert.equal(passObj.bytes, 25);
  assert.equal(passObj.profile, "zerolang-leaf-v1");
  assert.ok(passObj.instructions > 0);

  // Negative: disallowed syscall keeps exact exit 1 and actionable refusal fields
  const dir = mkdtempSync(join(tmpdir(), "zerolang-compact-vl-"));
  try {
    const badPath = join(dir, "bad.hex");
    writeFileSync(badPath, "0000: 31 c0 ; xor eax, eax\n0002: 0f 05 ; bad: syscall\n0004: c3 ; ret\n");
    const fullFail = runCli(["verify-leaf", "--file", badPath]);
    const compactFail = runCli(["verify-leaf", "--file", badPath, "--compact"]);
    assert.equal(fullFail.status, 1);
    assert.equal(compactFail.status, 1);
    assert.equal(compactFail.stdout.trimEnd().includes("\n"), false);
    assert.ok(compactFail.stdout.length < fullFail.stdout.length);
    const failObj = JSON.parse(compactFail.stdout) as {
      ok: boolean;
      code: string;
      offset: number;
      violatedInvariant: string;
      source: { line: number; label: string };
    };
    assert.equal(failObj.ok, false);
    assert.equal(failObj.code, "opcode-not-allowed");
    assert.equal(failObj.offset, 2);
    assert.equal(failObj.source.line, 2);
    assert.equal(failObj.source.label, "bad");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify --compact emits single-line summary JSON on pass and failed_ranges on refusal", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-compact-proj-"));
  try {
    const proj = join(dir, "demo");
    const mk = runCli(["new", proj, "--template", "elf64-pie"]);
    assert.equal(mk.status, 0, mk.stderr);

    const fullOk = runCli(["verify", "--project", proj]);
    const compactOk = runCli(["verify", "--project", proj, "--compact"]);
    assert.equal(fullOk.status, 0);
    assert.equal(compactOk.status, 0);
    assert.equal(compactOk.stdout.trimEnd().includes("\n"), false);
    assert.ok(compactOk.stdout.length * 4 < fullOk.stdout.length);
    const okObj = JSON.parse(compactOk.stdout) as {
      ok: boolean;
      code: string;
      ranges: { range_id: string; ok: boolean }[];
    };
    assert.equal(okObj.ok, true);
    assert.equal(okObj.ranges.length, 1);
    assert.equal(okObj.ranges[0]!.range_id, "leaf_main");

    // Negative: missing project still exits 1 with compact JSON
    const compactBad = runCli(["verify", "--project", join(dir, "missing"), "--compact"]);
    assert.equal(compactBad.status, 1);
    assert.equal(compactBad.stdout.trimEnd().includes("\n"), false);
    const badObj = JSON.parse(compactBad.stdout) as { ok: boolean; code: string };
    assert.equal(badObj.ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("run-leaf --compact and run-elf --compact omit boilerplate on pass and keep fault details on failure", () => {
  const fullLeaf = runCli(["run-leaf", "--code-hex", GOOD_LEAF_HEX, "--stdin-hex", "616263"]);
  const compactLeaf = runCli(["run-leaf", "--code-hex", GOOD_LEAF_HEX, "--stdin-hex", "616263", "--compact"]);
  assert.equal(fullLeaf.status, 0);
  assert.equal(compactLeaf.status, 0);
  assert.equal(compactLeaf.stdout.trimEnd().includes("\n"), false);
  assert.ok(compactLeaf.stdout.length * 5 < fullLeaf.stdout.length);
  const leafObj = JSON.parse(compactLeaf.stdout) as {
    ok: boolean;
    outcome: string;
    resultDec: string;
    verified: boolean;
    limits?: unknown;
  };
  assert.equal(leafObj.ok, true);
  assert.equal(leafObj.outcome, "returned");
  assert.equal(leafObj.resultDec, "294");
  assert.equal(leafObj.verified, true);
  assert.equal("limits" in leafObj, false);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-compact-elf-"));
  try {
    const proj = join(dir, "demo");
    assert.equal(runCli(["new", proj, "--template", "elf64-pie"]).status, 0);
    const fullElf = runCli(["run-elf", "--elf", join(proj, "app"), "--project", proj, "--stdin-hex", "616263"]);
    const compactElf = runCli([
      "run-elf",
      "--elf",
      join(proj, "app"),
      "--project",
      proj,
      "--stdin-hex",
      "616263",
      "--compact",
    ]);
    assert.equal(fullElf.status, 0);
    assert.equal(compactElf.status, 0);
    assert.equal(compactElf.stdout.trimEnd().includes("\n"), false);
    assert.ok(compactElf.stdout.length * 5 < fullElf.stdout.length);
    const elfObj = JSON.parse(compactElf.stdout) as {
      ok: boolean;
      exit: number;
      stdout: string;
      stdoutTruncated: boolean;
      stderrTruncated: boolean;
      verified: boolean;
      regions?: unknown;
    };
    assert.equal(elfObj.ok, true);
    assert.equal(elfObj.exit, 0);
    assert.equal(elfObj.stdoutTruncated, false);
    assert.equal(elfObj.stderrTruncated, false);
    assert.equal(elfObj.verified, true);
    assert.equal("regions" in elfObj, false);

    // Output truncation flags must be preserved under run-elf --compact when output exceeds cap.
    const truncElf = runCli([
      "run-elf",
      "--elf",
      join(proj, "app"),
      "--project",
      proj,
      "--stdin-hex",
      "616263",
      "--stdout-cap",
      "1",
      "--compact",
    ]);
    assert.equal(truncElf.status, 0);
    const truncObj = JSON.parse(truncElf.stdout) as {
      ok: boolean;
      stdoutTruncated: boolean;
      stderrTruncated: boolean;
    };
    assert.equal(truncObj.ok, true);
    assert.equal(truncObj.stdoutTruncated, true);
    assert.equal(truncObj.stderrTruncated, false);

    // Combining --compact with --break-offset, --watch-addr, --predict, or trace-leaf fails closed (exit 2).
    assert.equal(
      runCli(["run-leaf", "--code-hex", GOOD_LEAF_HEX, "--break-offset", "0", "--compact"]).status,
      2,
    );
    assert.equal(
      runCli(["run-leaf", "--code-hex", GOOD_LEAF_HEX, "--watch-addr", "0x1000:4:w", "--compact"]).status,
      2,
    );
    assert.equal(
      runCli(["trace-leaf", "--code-hex", GOOD_LEAF_HEX, "--compact"]).status,
      2,
    );
    assert.equal(
      runCli([
        "run-elf",
        "--elf",
        join(proj, "app"),
        "--project",
        proj,
        "--break-offset",
        "0",
        "--compact",
      ]).status,
      2,
    );
    assert.equal(
      runCli([
        "run-elf",
        "--elf",
        join(proj, "app"),
        "--project",
        proj,
        "--watch-addr",
        "0x1000:4:w",
        "--compact",
      ]).status,
      2,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("combining --scope and --compact emits compact scoped summaries on verify-leaf, lint, and lint-offsets", () => {
  const vl = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX, "--scope", "0x0..0x6", "--compact"]);
  assert.equal(vl.status, 0, vl.stderr);
  assert.equal(vl.stdout.trimEnd().includes("\n"), false);
  const vlObj = JSON.parse(vl.stdout) as {
    ok: boolean;
    code: string;
    bytes: number;
    instructions: number;
    scope: string;
  };
  assert.equal(vlObj.ok, true);
  assert.equal(vlObj.code, "verified");
  assert.equal(vlObj.bytes, 25);
  assert.equal(typeof vlObj.instructions, "number");
  assert.equal(vlObj.scope, "0x0..0x6");

  // Out-of-scope refusal still exits 1 with compact refusal fields.
  const vlFail = runCli(["verify-leaf", "--hex", "31 c0 0f 05 c3", "--scope", "0x0..0x2", "--compact"]);
  assert.equal(vlFail.status, 1);
  const vlFailObj = JSON.parse(vlFail.stdout) as { ok: boolean; code: string; scope: string };
  assert.equal(vlFailObj.ok, false);
  assert.equal(vlFailObj.code, "opcode-not-allowed");
  assert.equal(vlFailObj.scope, "0x0..0x2");

  const ln = runCli([
    "lint",
    "--file",
    "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
    "--scope",
    "lines:1..5",
    "--compact",
  ]);
  assert.equal(ln.status, 0, ln.stderr);
  const lnObj = JSON.parse(ln.stdout) as { ok: boolean; code: string; scope: string; advisories: number };
  assert.equal(lnObj.ok, true);
  assert.equal(lnObj.code, "lint-clean");
  assert.equal(lnObj.scope, "lines:1..5");
  assert.equal(typeof lnObj.advisories, "number");

  const lo = runCli([
    "lint-offsets",
    "--file",
    "examples/wc/src/x86_64/wc.hex",
    "--scope",
    "print_one",
    "--compact",
  ]);
  assert.equal(lo.status, 0, lo.stderr);
  const loObj = JSON.parse(lo.stdout) as { ok: boolean; code: string; scope: string; problems: unknown[] };
  assert.equal(loObj.ok, true);
  assert.equal(loObj.code, "offsets-match");
  assert.equal(loObj.scope, "print_one");
  assert.equal(loObj.problems.length, 0);
});

test("new, create, write, edit, test, and receipt --compact emit concise single-line summaries and fail closed on incompatible test flags", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-proj-compact-"));
  try {
    const proj = join(dir, "demo");
    // `--compact` before positional dir must not swallow dir.
    const created = runCli(["new", "--compact", proj, "--template", "elf64-pie"]);
    assert.equal(created.status, 0, created.stderr);
    assert.equal(created.stdout.trimEnd().includes("\n"), false);
    const crObj = JSON.parse(created.stdout) as { ok: boolean; dir: string; ranges: number; cases: number; next?: unknown };
    assert.equal(crObj.ok, true);
    assert.equal(crObj.dir, proj);
    assert.equal(crObj.ranges, 1);
    assert.equal(typeof crObj.cases, "number");
    assert.equal("next" in crObj, false);

    const leafPath = join(dir, "leaf.hex");
    const intentPath = join(dir, "intent.md");
    const testsPath = join(dir, "tests.json");
    writeFileSync(leafPath, GOOD_LEAF_HEX + "\n");
    writeFileSync(intentPath, "# sum\n");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "abc", stdin_hex: "616263", stdout: "294\n", exit: 0 }] }),
    );

    const wr = runCli([
      "write",
      "--project",
      proj,
      "--range",
      "leaf_main",
      "--leaf-file",
      leafPath,
      "--intent-file",
      intentPath,
      "--tests-file",
      testsPath,
      "--compact",
    ]);
    assert.equal(wr.status, 0, wr.stderr);
    assert.equal(wr.stdout.trimEnd().includes("\n"), false);
    const wrObj = JSON.parse(wr.stdout) as { ok: boolean; range: string; used_length: number; cases: number };
    assert.equal(wrObj.ok, true);
    assert.equal(wrObj.range, "leaf_main");
    assert.equal(wrObj.used_length, 25);
    assert.equal(wrObj.cases, 1);

    const ed = runCli([
      "edit",
      "--project",
      proj,
      "--range",
      "leaf_main",
      "--offset",
      "0",
      "--expected",
      "31 c0",
      "--new",
      "33 c0",
      "--compact",
    ]);
    assert.equal(ed.status, 0, ed.stderr);
    assert.equal(ed.stdout.trimEnd().includes("\n"), false);
    const edObj = JSON.parse(ed.stdout) as { ok: boolean; range: string; offset: number; length: number };
    assert.equal(edObj.ok, true);
    assert.equal(edObj.range, "leaf_main");
    assert.equal(edObj.offset, 0);
    assert.equal(edObj.length, 2);

    const tstFull = runCli(["test", "--project", proj]);
    const tst = runCli(["test", "--project", proj, "--compact"]);
    assert.equal(tstFull.status, 0);
    assert.equal(tst.status, 0, tst.stderr);
    assert.equal(tst.stdout.trimEnd().includes("\n"), false);
    assert.ok(tst.stdout.length * 3 < tstFull.stdout.length, "test --compact is >3x smaller");
    const tstObj = JSON.parse(tst.stdout) as { ok: boolean; executed: boolean; cases: number; passed: number };
    assert.equal(tstObj.ok, true);
    assert.equal(tstObj.executed, true);
    assert.equal(tstObj.cases, 1);
    assert.equal(tstObj.passed, 1);

    const rcFull = runCli(["receipt", "--project", proj]);
    const rc = runCli(["receipt", "--project", proj, "--compact"]);
    assert.equal(rcFull.status, 0);
    assert.equal(rc.status, 0, rc.stderr);
    assert.equal(rc.stdout.trimEnd().includes("\n"), false);
    assert.ok(rc.stdout.length < rcFull.stdout.length);
    const rcObj = JSON.parse(rc.stdout) as { ok: boolean; receipt_digest: string; ranges: number; cases: number };
    assert.equal(rcObj.ok, true);
    assert.ok(rcObj.receipt_digest.startsWith("sha256:"));
    assert.equal(rcObj.ranges, 1);
    assert.equal(rcObj.cases, 1);

    // Negative: test --compact refuses incompatible modes (--coverage, --scripts, --threads) with exit 2.
    assert.equal(runCli(["test", "--project", proj, "--coverage", "--compact"]).status, 2);
    assert.equal(runCli(["test", "--project", proj, "--scripts", "--compact"]).status, 2);
    assert.equal(runCli(["test", "--threads", "2", "--wasm", join(dir, "x.wasm"), "--compact"]).status, 2);

    // Empty-suite project created with `zero create --compact`.
    const emptyProj = join(dir, "empty");
    const created2 = runCli([
      "create",
      emptyProj,
      "--range",
      "entry:4096:64",
      "--leaf",
      "31 c0 c3",
      "--compact",
    ]);
    assert.equal(created2.status, 0, created2.stderr);
    assert.equal(created2.stdout.trimEnd().includes("\n"), false);
    const emptyTest = runCli(["test", "--project", emptyProj, "--compact"]);
    assert.equal(emptyTest.status, 0, emptyTest.stderr);
    const etObj = JSON.parse(emptyTest.stdout) as { ok: boolean; executed: boolean; cases: number };
    assert.equal(etObj.ok, true);
    assert.equal(etObj.executed, false);
    assert.equal(etObj.cases, 0);
    // The full report says plainly that 0 cases ran, not just that it "passed".
    const emptyTestFull = runCli(["test", "--project", emptyProj, "--no-compact"]);
    assert.equal(emptyTestFull.status, 0, emptyTestFull.stderr);
    const etfObj = JSON.parse(emptyTestFull.stdout) as {
      ok: boolean;
      executed: boolean;
      cases: unknown[];
      message: string;
    };
    assert.equal(etfObj.ok, true);
    assert.equal(etfObj.executed, false);
    assert.equal(etfObj.cases.length, 0);
    assert.match(etfObj.message, /0 cases ran/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("lint --compact and lint-offsets --compact emit single-line JSON on pass and cap problems on failure", () => {
  const fullLint = runCli(["lint", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex"]);
  const compactLint = runCli(["lint", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--compact"]);
  assert.equal(fullLint.status, 0);
  assert.equal(compactLint.status, 0);
  assert.equal(compactLint.stdout.trimEnd().includes("\n"), false);
  assert.ok(compactLint.stdout.length * 2 < fullLint.stdout.length);
  const lintObj = JSON.parse(compactLint.stdout) as { ok: boolean; problems: unknown[] };
  assert.equal(lintObj.ok, true);
  assert.equal(lintObj.problems.length, 0);

  const fullOff = runCli(["lint-offsets", "--file", "examples/wc/src/x86_64/wc.hex"]);
  const compactOff = runCli(["lint-offsets", "--file", "examples/wc/src/x86_64/wc.hex", "--compact"]);
  assert.equal(fullOff.status, 0);
  assert.equal(compactOff.status, 0);
  assert.equal(compactOff.stdout.trimEnd().includes("\n"), false);
  assert.ok(compactOff.stdout.length * 2 < fullOff.stdout.length);

  // Negative: ruler mismatch exits 1 with compact problem list
  const dir = mkdtempSync(join(tmpdir(), "zerolang-compact-lint-"));
  try {
    const bad = join(dir, "bad.hex");
    writeFileSync(bad, "0000: 31 c0 ; xor eax, eax\n0099: c3 ; ret\n");
    const cLintFail = runCli(["lint", "--file", bad, "--compact"]);
    assert.equal(cLintFail.status, 1);
    assert.equal(cLintFail.stdout.trimEnd().includes("\n"), false);
    const lf = JSON.parse(cLintFail.stdout) as { ok: boolean; problem_count: number; problems: unknown[] };
    assert.equal(lf.ok, false);
    assert.ok(lf.problem_count >= 1);

    const cOffFail = runCli(["lint-offsets", "--file", bad, "--compact"]);
    assert.equal(cOffFail.status, 1);
    assert.equal(cOffFail.stdout.trimEnd().includes("\n"), false);
    const of = JSON.parse(cOffFail.stdout) as { ok: boolean; problem_count: number; problems: unknown[] };
    assert.equal(of.ok, false);
    assert.ok(of.problem_count >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
