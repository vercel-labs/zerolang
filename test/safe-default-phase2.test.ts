import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  EXCEPTION_KINDS,
  NON_OVERRIDABLE_CODES,
  exceptionKindWaivesCode,
  parseExceptionsJson,
  parseSourceUnsafeMarkers,
} from "../src/audit/exceptions.ts";
import {
  RECEIPT_SCHEMA,
  checkReceipt,
  digestBytes,
  digestText,
  sealReceipt,
  type Receipt,
} from "../src/receipt/receipt.ts";
import { deriveAllowedSyscalls } from "../src/verify/syscalls.ts";
import { runCli } from "./harness.ts";

function fresh(prefix: string = "zerolang-p2-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function parseOut(res: { stdout: string }): Record<string, unknown> {
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

test("parseExceptionsJson and parseSourceUnsafeMarkers validate spans, budgets, and non-overridable codes", () => {
  const validSha = digestBytes([0x8a, 0x07]);
  const goodJson = JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 2,
    exceptions: [
      {
        id: "unchecked-first-byte",
        range_id: "leaf_main",
        offset: 0,
        length: 2,
        bytes_sha256: validSha,
        kind: "mem-bounds",
        invariant: "Caller guarantees buffer has at least 1 readable byte",
        mitigation: "Fuzz target tests lengths 0..64 against guard page",
        reviewed_by: "ctate",
      },
    ],
  });
  const ok = parseExceptionsJson(goodJson);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.ledger.exceptions.length, 1);
    assert.equal(ok.ledger.max_exceptions, 2);
  }

  // Span > 64 bytes refused
  const tooWide = parseExceptionsJson(JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 1,
    exceptions: [{
      id: "wide",
      range_id: "leaf_main",
      offset: 0,
      length: 65,
      bytes_sha256: validSha,
      kind: "mem-bounds",
      invariant: "too wide",
      mitigation: "none",
      reviewed_by: "ctate",
    }],
  }));
  assert.equal(tooWide.ok, false);
  if (!tooWide.ok) assert.equal(tooWide.code, "exception-span-too-large");

  // Budget exceeded refused
  const overBudget = parseExceptionsJson(JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 0,
    exceptions: [{
      id: "over",
      range_id: "leaf_main",
      offset: 0,
      length: 2,
      bytes_sha256: validSha,
      kind: "mem-bounds",
      invariant: "inv",
      mitigation: "mit",
      reviewed_by: "ctate",
    }],
  }));
  assert.equal(overBudget.ok, false);
  if (!overBudget.ok) assert.equal(overBudget.code, "exception-budget-exceeded");

  // Inline @unsafe markers (single + span, both `;` and `#` comments)
  const src = [
    "0000: 8a 07 ; @unsafe(id=one, kind=mem-bounds) mov al, [rdi]",
    "0002: 31 c0 # @unsafe-begin(id=span, kind=loop-termination) xor eax, eax",
    "0004: c3    # ret",
    "            # @unsafe-end(id=span)",
  ].join("\n");
  const markers = parseSourceUnsafeMarkers(src, "test.hex");
  assert.equal(markers.ok, true);
  if (markers.ok) {
    assert.equal(markers.markers.length, 2);
    assert.equal(markers.markers[0]?.id, "one");
    assert.equal(markers.markers[0]?.offset, 0);
    assert.equal(markers.markers[0]?.length, 2);
    assert.equal(markers.markers[1]?.id, "span");
    assert.equal(markers.markers[1]?.offset, 2);
    assert.equal(markers.markers[1]?.length, 3);
  }

  // Unclosed @unsafe-begin fails closed
  const unclosed = parseSourceUnsafeMarkers("0000: 90 ; @unsafe-begin(id=open, kind=mem-bounds) nop\n", "bad.hex");
  assert.equal(unclosed.ok, false);

  // Non-overridable codes are never waived by any exception kind
  for (const kind of EXCEPTION_KINDS) {
    for (const code of NON_OVERRIDABLE_CODES) {
      assert.equal(exceptionKindWaivesCode(kind, code), false, kind + " must not waive " + code);
    }
  }
});

test("deriveAllowedSyscalls maps verified envelope and audited catalog spans deterministically", () => {
  const syscalls = deriveAllowedSyscalls([
    { span_id: "envelope", span_kind: "envelope", file_offset: 0x1000, bytes_hex: "0f 05", encoding: "syscall", allowed: true, side_effect_class: null },
    { span_id: "mmap_fn", span_kind: "catalog", file_offset: 0x1200, bytes_hex: "0f 05", encoding: "syscall", allowed: true, side_effect_class: "syscall:mmap_rw" },
    { span_id: "bad", span_kind: "authored", file_offset: 0x1300, bytes_hex: "0f 05", encoding: "syscall", allowed: false, side_effect_class: null },
  ]);
  assert.deepEqual(syscalls, ["read", "write", "exit_group", "rt_sigreturn", "mmap", "munmap", "mprotect"]);
});

test("receipt binds optional exceptions_digest and rejects modified or missing exceptions.json", () => {
  const app = [0x31, 0xc0, 0xc3];
  const intent = "# intent\n";
  const tests = '{"cases":[]}\n';
  const exText = '{"schema":"zerolang-exceptions-v1","max_exceptions":0,"exceptions":[]}\n';
  const receipt: Receipt = {
    schema: RECEIPT_SCHEMA,
    app_digest: digestBytes(app),
    intent_digest: digestText(intent),
    tests_digest: digestText(tests),
    parent_digest: null,
    verifier: { name: "zero", version: "0.13.0", profile: "zerolang-leaf-v1" },
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    envelope_digest: "none:unpinned",
    results: { public: [], hidden: [] },
    ranges: [{
      range_id: "r0",
      file_offset: 0,
      image_relative_va: 0,
      capacity: 3,
      used_length: 3,
      digest: digestBytes(app),
      allowed_edges: [],
    }],
    exceptions_digest: digestText(exText),
  };
  const key = "0123456789abcdef0123456789abcdef";
  const sealed = sealReceipt(receipt, key);
  assert.equal(checkReceipt(sealed, { app, intent, tests, exceptions: exText }, key).ok, true);
  assert.equal(checkReceipt(sealed, { app, intent, tests, exceptions: exText + " " }, key).ok, false);
  assert.equal(checkReceipt(sealed, { app, intent, tests, exceptions: null }, key).ok, false);
});

test("zero verify and zero audit pass on elf64-pie-cet with incremental receipt caching and fail closed on hardening gaps", () => {
  const cetDir = fresh("zerolang-p2-cet-");
  const created = runCli(["new", cetDir, "--template", "elf64-pie-cet"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  // Unified verify with guard gaps + CET required verifies ranges fresh by default
  const vDefault = runCli(["verify", "--project", cetDir, "--require-guard-gaps", "--cet", "required"]);
  assert.equal(vDefault.status, 0, vDefault.stdout + vDefault.stderr);
  const vdJson = parseOut(vDefault);
  assert.equal(vdJson.ok, true);
  assert.equal(vdJson.cached_ranges, 0);
  assert.equal(vdJson.verified_ranges, 1);
  assert.deepEqual(vdJson.derived_syscalls, ["read", "write", "exit_group", "rt_sigreturn"]);

  // Explicit `--trust-local-receipt` opts into the local receipt shortcut on an unchanged range
  const vCached = runCli([
    "verify", "--project", cetDir, "--require-guard-gaps", "--cet", "required", "--trust-local-receipt",
  ]);
  assert.equal(vCached.status, 0, vCached.stdout + vCached.stderr);
  const vcJson = parseOut(vCached);
  assert.equal(vcJson.ok, true);
  assert.equal(vcJson.cached_ranges, 1);
  assert.equal(vcJson.verified_ranges, 0);
  assert.equal(vcJson.receipt_shortcut, "local_self_signed");

  // `--full` forces fresh range verification even when `--trust-local-receipt` is set
  const vFull = runCli([
    "verify", "--project", cetDir, "--require-guard-gaps", "--cet", "required", "--trust-local-receipt", "--full",
  ]);
  assert.equal(vFull.status, 0, vFull.stdout + vFull.stderr);
  const vfJson = parseOut(vFull);
  assert.equal(vfJson.ok, true);
  assert.equal(vfJson.cached_ranges, 0);
  assert.equal(vfJson.verified_ranges, 1);

  // `zero audit` with no exceptions passes
  const audited = runCli(["audit", "--project", cetDir]);
  assert.equal(audited.status, 0, audited.stdout + audited.stderr);
  assert.equal(parseOut(audited).total_exceptions, 0);

  // `elf64-pie` (no guard gaps / CET) fails `--require-guard-gaps --cet required`
  const pieDir = fresh("zerolang-p2-pie-");
  assert.equal(runCli(["new", pieDir, "--template", "elf64-pie"]).status, 0);
  const pieFail = runCli(["verify", "--project", pieDir, "--require-guard-gaps", "--cet", "required"]);
  assert.equal(pieFail.status, 1);
  assert.equal(parseOut(pieFail).code, "elf-guard-gap");
});

test("zero audit and zero verify enforce exception approval, staleness, unnecessary checks, and non-overridable bans", () => {
  const dir = fresh("zerolang-p2-ex-");
  assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);
  const appPath = join(dir, "app");

  // 1. Inline @unsafe without exceptions.json -> exception-unapproved
  const srcPath = join(dir, "leaf.hex");
  writeFileSync(srcPath, "0000: 48 89 f0 ; @unsafe(id=unapproved-site, kind=mem-bounds) mov rax, rsi\n0003: c3 ; ret\n");
  const unapproved = runCli(["audit", "--project", dir, "--source", srcPath, "--range", "leaf_main"]);
  assert.equal(unapproved.status, 1);
  assert.equal(parseOut(unapproved).code, "exception-unapproved");

  // 2. Approved exception on a range that already verifies cleanly -> exception-unnecessary
  const appBytes = readFileSync(appPath);
  const leafOff = 0x1100;
  const starterSlice = Array.from(appBytes.subarray(leafOff, leafOff + 3));
  writeFileSync(join(dir, "exceptions.json"), JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 2,
    exceptions: [{
      id: "unneeded",
      range_id: "leaf_main",
      offset: 0,
      length: 3,
      bytes_sha256: digestBytes(starterSlice),
      kind: "mem-bounds",
      invariant: "already safe",
      mitigation: "none",
      reviewed_by: "ctate",
    }],
  }, null, 2));
  const unneeded = runCli(["audit", "--project", dir]);
  assert.equal(unneeded.status, 1);
  assert.equal(parseOut(unneeded).code, "exception-unnecessary");

  // 3. Patch leaf_main in app with an unguarded read (`0f b6 07 c3` = movzx eax, byte [rdi]; ret, 4 bytes)
  // which fails verifyLeaf as `illegal-memory-access` at offset 0.
  const patchedApp = Buffer.from(appBytes);
  patchedApp[leafOff] = 0x0f;
  patchedApp[leafOff + 1] = 0xb6;
  patchedApp[leafOff + 2] = 0x07;
  patchedApp[leafOff + 3] = 0xc3;
  writeFileSync(appPath, patchedApp);

  // Stale hash (still hashes old starter bytes) -> exception-stale
  const stale = runCli(["audit", "--project", dir]);
  assert.equal(stale.status, 1);
  assert.equal(parseOut(stale).code, "exception-stale");

  // Update exceptions.json + matching source to cover the 3-byte `movzx eax, byte [rdi]`
  const unguardedSha = digestBytes([0x0f, 0xb6, 0x07]);
  writeFileSync(join(dir, "exceptions.json"), JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 1,
    exceptions: [{
      id: "unchecked-first-byte",
      range_id: "leaf_main",
      offset: 0,
      length: 3,
      bytes_sha256: unguardedSha,
      kind: "mem-bounds",
      invariant: "Envelope always maps a readable 4096-byte buffer at rdi even for len 0",
      mitigation: "Covered by zero fuzz --project with guard pages",
      reviewed_by: "ctate",
    }],
  }, null, 2));
  writeFileSync(srcPath, "0000: 0f b6 07 ; @unsafe(id=unchecked-first-byte, kind=mem-bounds) movzx eax, byte [rdi]\n0003: c3 ; ret\n");

  const auditOk = runCli(["audit", "--project", dir, "--source", srcPath, "--range", "leaf_main"]);
  assert.equal(auditOk.status, 0, auditOk.stdout + auditOk.stderr);
  assert.equal(parseOut(auditOk).total_exceptions, 1);

  const verifyWaived = runCli([
    "verify",
    "--project", dir,
    "--source", srcPath,
    "--range", "leaf_main",
    "--require-guard-gaps",
    "--cet", "required",
  ]);
  assert.equal(verifyWaived.status, 0, verifyWaived.stdout + verifyWaived.stderr);
  const vwJson = parseOut(verifyWaived) as { ok: boolean; ranges: { waived_by: string | null }[] };
  assert.equal(vwJson.ok, true);
  assert.equal(vwJson.ranges[0]?.waived_by, "unchecked-first-byte");

  // 4. Fuzz the project via `zero fuzz --project` and verify exception-site hit tracking + audit --fuzz-report
  if (process.platform === "linux" && process.arch === "x64") {
    const fuzzRes = runCli(["fuzz", "--project", dir, "--iterations", "5", "--seed", "1"]);
    assert.equal(fuzzRes.status, 0, fuzzRes.stdout + fuzzRes.stderr);
    const fuzzJson = parseOut(fuzzRes) as {
      ok: boolean;
      derived_syscalls: string[];
      exception_coverage: { total: number; executed: number; hits: { id: string; hits: number }[] };
    };
    assert.equal(fuzzJson.ok, true);
    assert.deepEqual(fuzzJson.derived_syscalls, ["read", "write", "exit_group", "rt_sigreturn"]);
    assert.equal(fuzzJson.exception_coverage.total, 1);
    assert.equal(fuzzJson.exception_coverage.executed, 1);
    assert.ok((fuzzJson.exception_coverage.hits[0]?.hits ?? 0) > 0);

    const fuzzReportPath = join(dir, "fuzz-report.json");
    writeFileSync(fuzzReportPath, fuzzRes.stdout);
    const auditWithHits = runCli(["audit", "--project", dir, "--fuzz-report", fuzzReportPath]);
    assert.equal(auditWithHits.status, 0, auditWithHits.stdout + auditWithHits.stderr);
    const ahJson = parseOut(auditWithHits) as { exceptions: { id: string; fuzz_hits: number | null }[] };
    assert.ok((ahJson.exceptions[0]?.fuzz_hits ?? 0) > 0);
  }

  // 5. Non-overridable failure (`undecodable` / `elf-inline-data`) is NEVER waived even with an opcode-ext exception
  const badBytes = [0x0f, 0x0b, 0xc3, 0x90]; // ud2
  const badApp = Buffer.from(appBytes);
  badApp[leafOff] = badBytes[0]!;
  badApp[leafOff + 1] = badBytes[1]!;
  badApp[leafOff + 2] = badBytes[2]!;
  badApp[leafOff + 3] = badBytes[3]!;
  writeFileSync(appPath, badApp);
  writeFileSync(join(dir, "exceptions.json"), JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 1,
    exceptions: [{
      id: "try-waive-ud2",
      range_id: "leaf_main",
      offset: 0,
      length: 2,
      bytes_sha256: digestBytes([0x0f, 0x0b]),
      kind: "opcode-ext",
      invariant: "attempt to waive ud2",
      mitigation: "none",
      reviewed_by: "ctate",
    }],
  }, null, 2));
  const badVerify = runCli(["verify", "--project", dir, "--full"]);
  assert.equal(badVerify.status, 1);
  assert.equal(parseOut(badVerify).ok, false);
});

test("zero verify and zero fuzz --project work on wasm32 projects", () => {
  const dir = fresh("zerolang-p2-wasm-");
  const wasmBytes = readFileSync(new URL("../examples/ocean-wasm/ocean.wasm", import.meta.url));
  writeFileSync(join(dir, "app"), wasmBytes);
  writeFileSync(join(dir, "intent.md"), "# Ocean wasm32 test\n");
  writeFileSync(join(dir, "project.json"), JSON.stringify({
    schema: "zerolang-project-v1",
    target: "wasm32-browser",
    abi: "zerolang-wasm32-browser-v1",
    ranges: [{
      range_id: "code_section",
      file_offset: 0,
      capacity: wasmBytes.length,
      used_length: wasmBytes.length,
      allowed_edges: [],
    }],
  }, null, 2));
  const testsDir = join(dir, "tests");
  writeFileSync(join(dir, "exceptions.json"), JSON.stringify({
    schema: "zerolang-exceptions-v1",
    max_exceptions: 0,
    exceptions: [],
  }, null, 2));
  // Create tests/public.json and tests/fuzz.json
  mkdirSync(testsDir, { recursive: true });
  writeFileSync(join(testsDir, "public.json"), '{"cases":[]}\n');
  writeFileSync(join(testsDir, "fuzz.json"), '{"schema":"zerolang-fuzz-v1","seed":1,"iterations":5,"max_input":64,"export_name":"buffer_table_ptr"}\n');

  const verified = runCli(["verify", "--project", dir]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  assert.equal(parseOut(verified).ok, true);

  const fuzzed = runCli(["fuzz", "--project", dir, "--iterations", "5", "--seed", "1"]);
  assert.equal(fuzzed.status, 0, fuzzed.stdout + fuzzed.stderr);
  const fj = parseOut(fuzzed) as { ok: boolean; mode: string };
  assert.equal(fj.ok, true);
  assert.equal(fj.mode, "wasm-interp");
});
