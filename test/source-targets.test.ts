import { test } from "node:test";
import assert from "node:assert/strict";

import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, runCli, readCatalogContract } from "./harness.ts";
import type { DecodedInsn } from "../src/verify/decode-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  checkSourceTargets,
  readSourceTargets,
  type SourceClaim,
} from "../src/verify/source-targets.ts";

type Report = {
  ok: boolean;
  code: string;
  message: string;
  facts: { bytes: number; instructions: number; branches: number } | null;
  sourceTargets: { lines: number; labels: number; checked: number } | null;
  offset: number | null;
  sourceLine: number | null;
  intendedLabel: string | null;
  intendedOffset: number | null;
  actualTarget: number | null;
  violatedInvariant: string | null;
};

function verify(hex: string): { status: number; report: Report } {
  const result = runCli(["verify-leaf", "--hex", hex]);
  return { status: result.status, report: JSON.parse(result.stdout) as Report };
}

// Hand-authored source. The comments are a read-only lens: the check below compares the
// label each branch names with the target its bytes decode to, and never supplies bytes.

// A guarded scan that stops at a newline and counts the bytes it visits. Every branch
// annotation here names the label it lands on.
const ANNOTATED_COUNTER = [
  "0000: 31 c0                 ; xor eax, eax",
  "0002: 48 85 f6              ; test rsi, rsi",
  "0005: 74 13                 ; jz done",
  "0007: 31 d2                 ; xor edx, edx",
  "0009: 80 3c 17 0a           ; loop: cmp byte [rdi+rdx], 0x0a",
  "000d: 75 03                 ; jne skip",
  "000f: 48 ff c0              ; inc rax",
  "0012: 48 ff c2              ; skip: inc rdx",
  "0015: 48 39 f2              ; cmp rdx, rsi",
  "0018: 72 ef                 ; jb loop",
  "001a: c3                    ; done: ret",
].join("\n");

// push rbx; test rsi,rsi; jz done; inc rbx; pop rbx; done: ret, with the short jump
// encoded one byte short: it lands on the restore at 0009 instead of the return at 000a.
const REL8_SHORT = [
  "0000: 53                    ; push rbx",
  "0001: 48 85 f6              ; test rsi, rsi",
  "0004: 74 03                 ; jz done",
  "0006: 48 ff c3              ; inc rbx",
  "0009: 5b                    ; pop rbx",
  "000a: c3                    ; done: ret",
].join("\n");

test("a leaf whose branch annotations name their labels verifies", () => {
  const { status, report } = verify(ANNOTATED_COUNTER);

  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.deepEqual(report.sourceTargets, { lines: 11, labels: 3, checked: 3 });
});

test("a near jump one byte short of its label is refused", () => {
  const { status, report } = verify(REL8_SHORT);

  assert.equal(status, 1);
  assert.equal(report.code, "branch-target-mismatch", report.message);
  assert.equal(report.sourceLine, 3);
  assert.equal(report.intendedLabel, "done");
  assert.equal(report.intendedOffset, 0x0a);
  assert.equal(report.actualTarget, 0x09);
  assert.equal(report.offset, 0x04);
  assert.match(report.message, /line 3/);
  assert.match(report.message, /done/);
  assert.match(report.message, /0009/);
});

test("a short jump named by its hex offset is compared the same way", () => {
  const source = REL8_SHORT.replace("; jz done", "; jz 000a");
  const { status, report } = verify(source);

  assert.equal(status, 1);
  assert.equal(report.code, "branch-target-mismatch", report.message);
  assert.equal(report.intendedLabel, "000a");
  assert.equal(report.intendedOffset, 0x0a);
  assert.equal(report.actualTarget, 0x09);
});

test("a near conditional jump one byte short of its label is refused", () => {
  const source = [
    "0000: 53                    ; push rbx",
    "0001: 48 85 f6              ; test rsi, rsi",
    "0004: 0f 84 03 00 00 00     ; jz done",
    "000a: 48 ff c3              ; inc rbx",
    "000d: 5b                    ; pop rbx",
    "000e: c3                    ; done: ret",
  ].join("\n");
  const { status, report } = verify(source);

  assert.equal(status, 1);
  assert.equal(report.code, "branch-target-mismatch", report.message);
  assert.equal(report.sourceLine, 3);
  assert.equal(report.intendedOffset, 0x0e);
  assert.equal(report.actualTarget, 0x0d);
  assert.equal(report.offset, 0x04);
});

test("a near jump one byte short of its label is refused", () => {
  const source = [
    "0000: 53                    ; push rbx",
    "0001: 48 85 f6              ; test rsi, rsi",
    "0004: 74 05                 ; jz body",
    "0006: e9 03 00 00 00        ; jmp done",
    "000b: 48 ff c3              ; body: inc rbx",
    "000e: 5b                    ; pop rbx",
    "000f: c3                    ; done: ret",
  ].join("\n");
  const { status, report } = verify(source);

  assert.equal(status, 1);
  assert.equal(report.code, "branch-target-mismatch", report.message);
  assert.equal(report.sourceLine, 4);
  assert.equal(report.intendedLabel, "done");
  assert.equal(report.intendedOffset, 0x0f);
  assert.equal(report.actualTarget, 0x0e);
  assert.equal(report.offset, 0x06);
});

test("a label on its own line names the offset of the next byte", () => {
  const good = [
    "0000: 48 85 f6              ; test rsi, rsi",
    "0003: 74 04                 ; jz empty",
    "0005: 48 ff c2              ; inc rdx",
    "0008: 90                    ; nop",
    "; empty:",
    "0009: c3                    ; ret",
  ].join("\n");
  const { status, report } = verify(good);
  assert.equal(status, 0, report.message);
  assert.deepEqual(report.sourceTargets, { lines: 6, labels: 1, checked: 1 });

  const short = good.replace("0003: 74 04", "0003: 74 03");
  const refused = verify(short);
  assert.equal(refused.status, 1);
  assert.equal(refused.report.code, "branch-target-mismatch", refused.report.message);
  assert.equal(refused.report.intendedLabel, "empty");
  assert.equal(refused.report.intendedOffset, 0x09);
  assert.equal(refused.report.actualTarget, 0x08);
});

test("an annotation that names a call where the bytes jump is refused", () => {
  const source = REL8_SHORT.replace("; jz done", "; call done");
  const { status, report } = verify(source);

  assert.equal(status, 1);
  assert.equal(report.code, "branch-kind-mismatch", report.message);
  assert.equal(report.sourceLine, 3);
  assert.equal(report.actualTarget, 0x09);
});

test("an annotation that names a label the source never defines is refused", () => {
  const source = REL8_SHORT.replace("; jz done", "; jz nowhere");
  const { status, report } = verify(source);

  assert.equal(status, 1);
  assert.equal(report.code, "label-unknown", report.message);
  assert.equal(report.sourceLine, 3);
  assert.equal(report.intendedLabel, "nowhere");
  assert.equal(report.intendedOffset, null);
});

test("two definitions of one label are refused", () => {
  const source = ANNOTATED_COUNTER.replace(
    "0007: 31 d2                 ; xor edx, edx",
    "0007: 31 d2                 ; loop: xor edx, edx",
  );
  const { status, report } = verify(source);

  assert.equal(status, 1);
  assert.equal(report.code, "label-duplicate", report.message);
  assert.equal(report.intendedLabel, "loop");
});

test("a leaf with no annotations makes no source claims", () => {
  const { status, report } = verify("31 c0 c3");

  assert.equal(status, 0);
  assert.deepEqual(report.sourceTargets, { lines: 0, labels: 0, checked: 0 });
});

test("create verifies the labels in the leaf it is given", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-labels-"));
  const good = runCli(["create", dir + "/good", "--range", "leaf_count:4096:64", "--leaf", ANNOTATED_COUNTER]);
  assert.equal(good.status, 0, good.stdout + good.stderr);

  const short = runCli([
    "create",
    dir + "/short",
    "--range",
    "leaf_count:4096:64",
    "--leaf",
    REL8_SHORT,
  ]);
  assert.equal(short.status, 1);
  assert.match(short.stdout, /branch-target-mismatch/);
});

// The direct-call leaf the docs publish: it calls `core/find_byte@0.0.0` at 0x2000 from
// a caller pinned at 0x1000, so the displacement is 0x0ff5. The annotation names the
// address the callee is pinned at, not an offset inside these 13 bytes.
const DIRECT_CALL = [
  "0000: ba 0a 00 00 00 ; mov edx, 10",
  "0005: 53             ; push rbx",
  "0006: e8 f5 0f 00 00 ; call 0x2000 (core/find_byte@0.0.0)",
  "000b: 5b             ; pop rbx",
  "000c: c3             ; ret",
].join("\n");

function directCallFiles(leaf: string): { calls: string; leaf: string } {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-direct-call-"));
  const contract = readCatalogContract(join(ROOT, "catalog/core/find_byte@0.0.0/x86_64"));
  const calls = join(dir, "calls.json");
  writeFileSync(
    calls,
    JSON.stringify(
      {
        caller_range_id: "leaf_find_nl",
        caller_va: 0x1000,
        targets: [{ range_id: "cat_find_byte_0_0_0", entry_va: 0x2000, contract }],
      },
      null,
      2,
    ),
    "utf8",
  );
  const file = join(dir, "leaf.hex");
  writeFileSync(file, leaf, "utf8");
  return { calls, leaf: file };
}

test("a direct call that names the callee's address verifies from a hex file", () => {
  const files = directCallFiles(DIRECT_CALL);
  const result = runCli(["verify-leaf", "--file", files.leaf, "--calls", files.calls]);
  const report = JSON.parse(result.stdout) as Report;

  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(report.ok, true);
  assert.deepEqual(report.sourceTargets, { lines: 5, labels: 0, checked: 1 });
});

test("a direct call whose annotation names another address is refused", () => {
  const files = directCallFiles(DIRECT_CALL.replace("call 0x2000", "call 0x2001"));
  const result = runCli(["verify-leaf", "--file", files.leaf, "--calls", files.calls]);
  const report = JSON.parse(result.stdout) as Report;

  assert.equal(result.status, 1);
  assert.equal(report.code, "branch-target-mismatch", report.message);
  assert.equal(report.sourceLine, 3);
  assert.equal(report.intendedOffset, 0x2001);
  assert.equal(report.actualTarget, 0x1000);
  assert.match(report.message, /2000 at the caller VA/);
});

// The v1 leaf subset has no call encoding, so a call is checked here at the level the
// check sees: a decoded instruction that carries a direct target.
function insn(offset: number, opName: string, branchTarget: number | null): DecodedInsn {
  let branchKind: "jmp" | "jcc" | "ret" | null = null;
  let conditional = false;
  if (opName === "jmp") branchKind = "jmp";
  if (opName === "jcc") {
    branchKind = "jcc";
    conditional = true;
  }
  if (opName === "ret") branchKind = "ret";
  return {
    offset,
    length: 1,
    bytesHex: "",
    opClass: opName,
    opName,
    opWidth: 64,
    srcWidth: 64,
    dstSubReg: null,
    srcSubReg: null,
    flagEffect: "none",
    immediateU32: null,
    immediateLo: null,
    immediateHi: null,
    condition: null,
    dstReg: null,
    srcReg: null,
    srcReg2: null,
    readsRegs: [],
    writesRegs: [],
    branchTarget,
    branchKind,
    memAccess: [],
    immediate: null,
    stackDelta: 0,
    terminates: branchKind !== null && !conditional,
    conditional,
    lockPrefix: false,
    operandModifier: false,
    writeback: "none",
  };
}

const CALL_SOURCE = [
  "0000: 31 c0                 ; xor eax, eax",
  "0002: e8 01 00 00 00        ; call helper",
  "0007: c3                    ; ret",
  "000a: c3                    ; helper: ret",
].join("\n");

function claimsOf(source: string): SourceClaim[] {
  const parsed = parseHexInput(source);
  if (parsed.ok === false) {
    assert.fail("the fixture source does not parse");
  }
  const read = readSourceTargets(parsed.lines);
  if (read.ok === false) {
    assert.fail(read.problem.message);
  }
  return read.claims;
}

test("a call one byte short of its label is refused", () => {
  const insns = [insn(0, "xor", null), insn(2, "call", 0x07), insn(7, "ret", null), insn(8, "ret", null)];
  const problem = checkSourceTargets(claimsOf(CALL_SOURCE), insns);

  assert.notEqual(problem, null);
  if (problem === null) {
    assert.fail("the short call was accepted");
  }
  assert.equal(problem.code, "branch-target-mismatch");
  assert.equal(problem.line, 2);
  assert.equal(problem.intendedLabel, "helper");
  assert.equal(problem.intendedOffset, 0x08);
  assert.equal(problem.actualTarget, 0x07);
});

test("a call that lands on its label is accepted", () => {
  const insns = [insn(0, "xor", null), insn(2, "call", 0x08), insn(7, "ret", null), insn(8, "ret", null)];
  assert.equal(checkSourceTargets(claimsOf(CALL_SOURCE), insns), null);
});

test("a call may name its target at the caller VA, and only a call", () => {
  const insns = [insn(0, "call", 0x1000)];
  const claim = claimsOf("0000: e8 fb 0f 00 00     ; call 0x2000");

  assert.notEqual(checkSourceTargets(claim, insns), null, "without a call context the address is no name");
  assert.equal(checkSourceTargets(claim, insns, 0x1000), null);
  assert.notEqual(checkSourceTargets(claim, insns, 0x1001), null, "a caller at 0x1001 reaches 0x2001");

  const jump = claimsOf("0000: e9 fb 0f 00 00     ; jmp 0x2000");
  assert.notEqual(checkSourceTargets(jump, [insn(0, "jmp", 0x1000)], 0x1000), null, "a jump never leaves the leaf");
});
