import { test } from "node:test";
import assert from "node:assert/strict";

import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, runCli, readCatalogContract } from "./harness.ts";
import { X86_64_ARCH } from "../src/arch/descriptor.ts";
import type { DecodedInsn } from "../src/verify/decode-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  checkSourceTargets,
  readSourceTargets,
  type SourceCallTargetRange,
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

// Hand-authored AArch64 bounded byte-sum loop (`zerolang-leaf-arm64-v1`: x0=buf, x1=len -> x0).
// Every branch annotation names its exact label.
const ARM64_LOOP_GOOD = [
  "0000: 02 00 80 d2 ; mov x2, #0",
  "0004: 03 00 80 d2 ; mov x3, #0",
  "0008: e1 00 00 b4 ; cbz x1, done",
  "000c: 1f 20 03 d5 ; loop: nop",
  "0010: 04 68 62 38 ; ldrb w4, [x0, x2]",
  "0014: 63 00 04 8b ; add x3, x3, x4",
  "0018: 42 04 00 91 ; add x2, x2, #1",
  "001c: 5f 00 01 eb ; cmp x2, x1",
  "0020: 63 ff ff 54 ; b.lo loop",
  "0024: e0 03 03 aa ; done: mov x0, x3",
  "0028: c0 03 5f d6 ; ret",
].join("\n");

// Same loop, but the back edge `b.lo loop` is encoded one instruction late (0x10 instead of 0x0c).
// The bytes alone still verify as a bounded loop; only the source-target check catches the drift.
const ARM64_LOOP_LATE_BACKEDGE = ARM64_LOOP_GOOD.replace(
  "0020: 63 ff ff 54 ; b.lo loop",
  "0020: 83 ff ff 54 ; b.lo loop",
);

const ARM64_LOOP_LATE_UNANNOTATED = ARM64_LOOP_LATE_BACKEDGE
  .split("\n")
  .map((line) => line.split(";")[0]!.trim())
  .join("\n");

const REL8_SHORT_UNANNOTATED = REL8_SHORT
  .split("\n")
  .map((line) => line.split(";")[0]!.trim())
  .join("\n");

test("write --leaf-file checks source branch targets and fails closed without publishing", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-write-targets-"));
  const proj = join(dir, "proj");
  const created = runCli(["create", proj, "--range", "leaf_main:4096:128", "--leaf", "31 c0 c3"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const revBefore = (JSON.parse(created.stdout) as { revision: string }).revision;
  const appBefore = readFileSync(join(proj, "app"));

  // Negative: branch-target-mismatch via --leaf-file refuses and leaves revision untouched.
  const badPath = join(dir, "short.hex");
  writeFileSync(badPath, REL8_SHORT, "utf8");
  const badRes = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", badPath]);
  assert.equal(badRes.status, 1, badRes.stdout + badRes.stderr);
  const badJson = JSON.parse(badRes.stdout) as Record<string, unknown>;
  assert.equal(badJson.code, "branch-target-mismatch");
  assert.equal(badJson.sourceLine, 3);
  assert.equal(badJson.intendedLabel, "done");
  assert.equal(badJson.intendedOffset, 0x0a);
  assert.equal(badJson.actualTarget, 0x09);
  assert.equal(badJson.offset, 0x04);
  assert.deepEqual(readFileSync(join(proj, "app")), appBefore);

  // Negative: branch-kind-mismatch, label-unknown, and label-duplicate all fail closed on write --leaf-file.
  const kindPath = join(dir, "kind.hex");
  writeFileSync(kindPath, REL8_SHORT.replace("; jz done", "; call done"), "utf8");
  const kindRes = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", kindPath]);
  assert.equal(kindRes.status, 1);
  assert.equal((JSON.parse(kindRes.stdout) as { code: string }).code, "branch-kind-mismatch");

  const unkPath = join(dir, "unk.hex");
  writeFileSync(unkPath, REL8_SHORT.replace("; jz done", "; jz nowhere"), "utf8");
  const unkRes = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", unkPath]);
  assert.equal(unkRes.status, 1);
  assert.equal((JSON.parse(unkRes.stdout) as { code: string }).code, "label-unknown");

  const dupPath = join(dir, "dup.hex");
  writeFileSync(
    dupPath,
    ANNOTATED_COUNTER.replace("0007: 31 d2                 ; xor edx, edx", "0007: 31 d2                 ; loop: xor edx, edx"),
    "utf8",
  );
  const dupRes = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", dupPath]);
  assert.equal(dupRes.status, 1);
  assert.equal((JSON.parse(dupRes.stdout) as { code: string }).code, "label-duplicate");

  // Negative: --leaf-hex with mismatched annotation also fails closed.
  const badHexRes = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-hex", REL8_SHORT]);
  assert.equal(badHexRes.status, 1);
  assert.equal((JSON.parse(badHexRes.stdout) as { code: string }).code, "branch-target-mismatch");

  const revs = JSON.parse(runCli(["revisions", "--project", proj]).stdout) as { current: string };
  assert.equal(revs.current, revBefore, "refused writes must not advance the current revision");

  // Positive: matching annotations publish cleanly.
  const goodPath = join(dir, "good.hex");
  writeFileSync(goodPath, ANNOTATED_COUNTER, "utf8");
  const goodRes = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", goodPath]);
  assert.equal(goodRes.status, 0, goodRes.stdout + goodRes.stderr);
  assert.equal((JSON.parse(goodRes.stdout) as { ok: boolean }).ok, true);
});

test("create --leaf-file checks source branch targets and handles flag errors", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-create-leaf-file-"));
  const goodPath = join(dir, "good.hex");
  const badPath = join(dir, "bad.hex");
  writeFileSync(goodPath, ANNOTATED_COUNTER, "utf8");
  writeFileSync(badPath, REL8_SHORT, "utf8");

  // Positive: create --leaf-file publishes cleanly.
  const goodDir = join(dir, "good-proj");
  const goodRes = runCli(["create", goodDir, "--range", "leaf_main:4096:128", "--leaf-file", goodPath]);
  assert.equal(goodRes.status, 0, goodRes.stdout + goodRes.stderr);
  assert.equal(existsSync(join(goodDir, "project.json")), true);

  // Negative: create --leaf-file refuses branch-target-mismatch and creates no project directory.
  const badDir = join(dir, "bad-proj");
  const badRes = runCli(["create", badDir, "--range", "leaf_main:4096:128", "--leaf-file", badPath]);
  assert.equal(badRes.status, 1, badRes.stdout + badRes.stderr);
  const badJson = JSON.parse(badRes.stdout) as { code: string; verifier: { sourceLine: number; intendedLabel: string; intendedOffset: number; actualTarget: number } };
  assert.equal(badJson.code, "branch-target-mismatch");
  assert.equal(badJson.verifier.sourceLine, 3);
  assert.equal(badJson.verifier.intendedLabel, "done");
  assert.equal(badJson.verifier.intendedOffset, 0x0a);
  assert.equal(badJson.verifier.actualTarget, 0x09);
  assert.equal(existsSync(badDir), false, "refused create --leaf-file must leave no project directory");

  // Positive: new --template --leaf-file accepts matching annotations and refuses mismatched ones.
  const newBadDir = join(dir, "new-bad");
  const newBad = runCli(["new", newBadDir, "--template", "elf64-pie", "--leaf-file", badPath]);
  assert.equal(newBad.status, 1, newBad.stdout + newBad.stderr);
  assert.equal((JSON.parse(newBad.stdout) as { code: string }).code, "branch-target-mismatch");
  assert.equal(existsSync(newBadDir), false);

  const newGoodDir = join(dir, "new-good");
  const newGood = runCli(["new", newGoodDir, "--template", "elf64-pie", "--leaf-file", goodPath]);
  assert.equal(newGood.status, 0, newGood.stdout + newGood.stderr);
  assert.equal(existsSync(join(newGoodDir, "project.json")), true);

  // Negative: --leaf and --leaf-file together is a usage error (exit 2).
  const bothRes = runCli([
    "create", join(dir, "both-proj"), "--range", "leaf_main:4096:128", "--leaf", "31 c0 c3", "--leaf-file", goodPath,
  ]);
  assert.equal(bothRes.status, 2);

  // Negative: unreadable --leaf-file is a usage error (exit 2).
  const missingRes = runCli([
    "create", join(dir, "missing-proj"), "--range", "leaf_main:4096:128", "--leaf-file", join(dir, "nope.hex"),
  ]);
  assert.equal(missingRes.status, 2);
});

test("arm64 loop back edge one instruction late is refused by create --leaf-file, write --leaf-file, and test --project --source", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-targets-"));
  const goodPath = join(dir, "loop-good.hex");
  const latePath = join(dir, "loop-late.hex");
  const unannPath = join(dir, "loop-late-unann.hex");
  writeFileSync(goodPath, ARM64_LOOP_GOOD, "utf8");
  writeFileSync(latePath, ARM64_LOOP_LATE_BACKEDGE, "utf8");
  writeFileSync(unannPath, ARM64_LOOP_LATE_UNANNOTATED, "utf8");

  // Sanity check: without annotations, the late back-edge bytes themselves verify on AArch64.
  const unannVerify = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", unannPath]);
  assert.equal(unannVerify.status, 0, unannVerify.stdout + unannVerify.stderr);

  // 1. create --leaf-file refuses the late back edge and creates no project.
  const badCreateDir = join(dir, "bad-arm64");
  const badCreate = runCli([
    "create", badCreateDir, "--target", "linux-aarch64", "--range", "leaf_main:4096:128", "--leaf-file", latePath,
  ]);
  assert.equal(badCreate.status, 1, badCreate.stdout + badCreate.stderr);
  const badCreateJson = JSON.parse(badCreate.stdout) as { code: string; verifier: { sourceLine: number; intendedLabel: string; intendedOffset: number; actualTarget: number } };
  assert.equal(badCreateJson.code, "branch-target-mismatch");
  assert.equal(badCreateJson.verifier.sourceLine, 9);
  assert.equal(badCreateJson.verifier.intendedLabel, "loop");
  assert.equal(badCreateJson.verifier.intendedOffset, 0x0c);
  assert.equal(badCreateJson.verifier.actualTarget, 0x10);
  assert.equal(existsSync(badCreateDir), false);

  // 2. create --leaf-file accepts the matching AArch64 loop.
  const goodCreateDir = join(dir, "good-arm64");
  const goodCreate = runCli([
    "create", goodCreateDir, "--target", "linux-aarch64", "--range", "leaf_main:4096:128", "--leaf-file", goodPath,
  ]);
  assert.equal(goodCreate.status, 0, goodCreate.stdout + goodCreate.stderr);

  // 3. write --leaf-file on an elf64-pie-arm64 project refuses the late back edge and accepts the good loop.
  const pieDir = join(dir, "pie-arm64");
  const pieNew = runCli(["new", pieDir, "--template", "elf64-pie-arm64"]);
  assert.equal(pieNew.status, 0, pieNew.stdout + pieNew.stderr);

  const badWrite = runCli(["write", "--project", pieDir, "--range", "leaf_main", "--leaf-file", latePath]);
  assert.equal(badWrite.status, 1, badWrite.stdout + badWrite.stderr);
  const badWriteJson = JSON.parse(badWrite.stdout) as Record<string, unknown>;
  assert.equal(badWriteJson.code, "branch-target-mismatch");
  assert.equal(badWriteJson.sourceLine, 9);
  assert.equal(badWriteJson.intendedLabel, "loop");
  assert.equal(badWriteJson.intendedOffset, 0x0c);
  assert.equal(badWriteJson.actualTarget, 0x10);

  // Write the unannotated late-back-edge bytes (which verify on bytes alone), then check with test --project --source.
  const unannWrite = runCli(["write", "--project", pieDir, "--range", "leaf_main", "--leaf-file", unannPath]);
  assert.equal(unannWrite.status, 0, unannWrite.stdout + unannWrite.stderr);

  const badTest = runCli(["test", "--project", pieDir, "--range", "leaf_main", "--source", latePath]);
  assert.equal(badTest.status, 1, badTest.stdout + badTest.stderr);
  const badTestJson = JSON.parse(badTest.stdout) as Record<string, unknown>;
  assert.equal(badTestJson.code, "branch-target-mismatch");
  assert.equal(badTestJson.sourceLine, 9);
  assert.equal(badTestJson.intendedLabel, "loop");
  assert.equal(badTestJson.intendedOffset, 0x0c);
  assert.equal(badTestJson.actualTarget, 0x10);

  // Write the good annotated loop and verify test --project --source passes.
  const goodWrite = runCli(["write", "--project", pieDir, "--range", "leaf_main", "--leaf-file", goodPath]);
  assert.equal(goodWrite.status, 0, goodWrite.stdout + goodWrite.stderr);

  const goodTest = runCli(["test", "--project", pieDir, "--range", "leaf_main", "--source", goodPath]);
  assert.equal(goodTest.status, 0, goodTest.stdout + goodTest.stderr);
  assert.equal((JSON.parse(goodTest.stdout) as { ok: boolean }).ok, true);
});

test("zero test --project --source verifies bytes and annotations and fails closed on mismatches", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-test-source-"));
  const proj = join(dir, "proj");
  const created = runCli(["create", proj, "--range", "leaf_main:4096:128", "--leaf", REL8_SHORT_UNANNOTATED]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  // Negative: matching bytes but bad annotation -> branch-target-mismatch.
  const badSrc = join(dir, "short.hex");
  writeFileSync(badSrc, REL8_SHORT, "utf8");
  const badRes = runCli(["test", "--project", proj, "--source", badSrc]);
  assert.equal(badRes.status, 1, badRes.stdout + badRes.stderr);
  const badJson = JSON.parse(badRes.stdout) as Record<string, unknown>;
  assert.equal(badJson.code, "branch-target-mismatch");
  assert.equal(badJson.sourceLine, 3);
  assert.equal(badJson.intendedLabel, "done");
  assert.equal(badJson.intendedOffset, 0x0a);
  assert.equal(badJson.actualTarget, 0x09);

  // Negative: differing byte -> source-image-mismatch.
  const diffSrc = join(dir, "diff.hex");
  writeFileSync(diffSrc, REL8_SHORT.replace("0006: 48 ff c3", "0006: 48 ff c2"), "utf8");
  const diffRes = runCli(["test", "--project", proj, "--source", diffSrc]);
  assert.equal(diffRes.status, 1, diffRes.stdout + diffRes.stderr);
  assert.equal((JSON.parse(diffRes.stdout) as { code: string }).code, "source-image-mismatch");

  // Negative: shorter source -> source-length-mismatch.
  const shortLenSrc = join(dir, "trunc.hex");
  writeFileSync(shortLenSrc, "0000: 53 ; push rbx\n", "utf8");
  const lenRes = runCli(["test", "--project", proj, "--source", shortLenSrc]);
  assert.equal(lenRes.status, 1, lenRes.stdout + lenRes.stderr);
  assert.equal((JSON.parse(lenRes.stdout) as { code: string }).code, "source-length-mismatch");

  // Negative: --source combined with --scripts or --diff is a usage error (exit 2).
  assert.equal(runCli(["test", "--scripts", "--dir", proj, "--source", badSrc]).status, 2);
  assert.equal(runCli(["test", "--project", proj, "--diff", "--source", badSrc]).status, 2);
  assert.equal(runCli(["test", "--project", proj, "--source", join(dir, "missing.hex")]).status, 2);

  // Positive: matching bytes and matching annotations pass.
  const fixedSrc = join(dir, "fixed.hex");
  writeFileSync(
    fixedSrc,
    [
      "0000: 53                    ; push rbx",
      "0001: 48 85 f6              ; test rsi, rsi",
      "0004: 74 03                 ; jz restore",
      "0006: 48 ff c3              ; inc rbx",
      "0009: 5b                    ; restore: pop rbx",
      "000a: c3                    ; ret",
    ].join("\n"),
    "utf8",
  );
  const okRes = runCli(["test", "--project", proj, "--source", fixedSrc]);
  assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
  assert.equal((JSON.parse(okRes.stdout) as { ok: boolean }).ok, true);
});

test("a call annotated with a hex offset inside a placed catalog range is read strictly as a VA", () => {
  const targets: SourceCallTargetRange[] = [
    { entryVa: 0x1000, codeBytes: 0x40, allowedOffsets: [0] },
    { entryVa: 0x3000, codeBytes: 0x40, allowedOffsets: [0, 0x10] },
  ];

  // Caller at 0x2000 encodes a call to 0x3000 (leaf-relative branchTarget = +0x1000).
  // Annotating `call 0x1000` names an offset inside the first placed catalog range [0x1000, 0x1040),
  // so it must NOT match the coincidental leaf-relative offset 0x1000.
  const insnsCall3000 = [insn(0, "call", 0x1000)];
  const claim1000 = claimsOf("0000: e8 fb 0f 00 00 ; call 0x1000");
  const ambig = checkSourceTargets(claim1000, insnsCall3000, 0x2000, X86_64_ARCH, null, targets);
  assert.notEqual(ambig, null, "call 0x1000 inside placed range [0x1000, 0x1040) must not match leaf-relative +0x1000");
  assert.equal(ambig?.code, "branch-target-mismatch");

  // Annotating the exact VA 0x3000 is accepted.
  const claim3000 = claimsOf("0000: e8 fb 0f 00 00 ; call 0x3000");
  assert.equal(checkSourceTargets(claim3000, insnsCall3000, 0x2000, X86_64_ARCH, null, targets), null);

  // Annotating a non-matching interior offset inside [0x3000, 0x3040) is refused.
  const claim3004 = claimsOf("0000: e8 fb 0f 00 00 ; call 0x3004");
  const interior = checkSourceTargets(claim3004, insnsCall3000, 0x2000, X86_64_ARCH, null, targets);
  assert.equal(interior?.code, "branch-target-mismatch");

  // Annotating a matching allowed non-zero entry offset 0x3010 inside [0x3000, 0x3040) is accepted.
  const insnsCall3010 = [insn(0, "call", 0x1010)];
  const claim3010 = claimsOf("0000: e8 0b 10 00 00 ; call 0x3010");
  assert.equal(checkSourceTargets(claim3010, insnsCall3010, 0x2000, X86_64_ARCH, null, targets), null);

  // A cross-range tail call (`jmp` in tailCallOffsets) follows the exact same rule.
  const tailOffsets = new Set<number>([0]);
  const tailInsn = [insn(0, "jmp", 0x1000)];
  const tailClaim1000 = claimsOf("0000: e9 fb 0f 00 00 ; jmp 0x1000");
  assert.equal(
    checkSourceTargets(tailClaim1000, tailInsn, 0x2000, X86_64_ARCH, tailOffsets, targets)?.code,
    "branch-target-mismatch",
  );
  const tailClaim3000 = claimsOf("0000: e9 fb 0f 00 00 ; jmp 0x3000");
  assert.equal(checkSourceTargets(tailClaim3000, tailInsn, 0x2000, X86_64_ARCH, tailOffsets, targets), null);
});

test("write --leaf-file and test --project --source enforce the placed catalog call offset rule end to end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-placed-call-targets-"));
  const proj = join(dir, "proj");
  const bundle = join(ROOT, "catalog/core/find_byte@0.0.0/x86_64");

  // Place cat_a at 0x1000, leaf_main at 0x2000, cat_b at 0x3000.
  // In leaf_main (0x2000), a call to cat_b (0x3000) has leaf-relative branchTarget = +0x1000,
  // which numerically equals cat_a's entry VA (0x1000).
  const created = runCli([
    "create", proj,
    "--range", "leaf_main:8192:64",
    "--range", "cat_a:4096:64",
    "--range", "cat_b:12288:64",
    "--leaf", "31 c0 c3",
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  assert.equal(runCli(["catalog", "place", "--project", proj, "--bundle", bundle, "--range", "cat_a"]).status, 0);
  assert.equal(runCli(["catalog", "place", "--project", proj, "--bundle", bundle, "--range", "cat_b"]).status, 0);

  // Exact VA 0x3000 (cat_b entry): accepted by write --leaf-file and test --project --source.
  const goodCallPath = join(dir, "call-good.hex");
  writeFileSync(goodCallPath, DIRECT_CALL.replace("call 0x2000", "call 0x3000"), "utf8");

  // Ambiguous 0x1000 (cat_a entry VA == leaf-relative offset to cat_b): refused as branch-target-mismatch.
  const ambigCallPath = join(dir, "call-ambig.hex");
  writeFileSync(ambigCallPath, DIRECT_CALL.replace("call 0x2000", "call 0x1000"), "utf8");

  // Interior offset 0x3004 inside cat_b while bytes target 0x3000: refused as branch-target-mismatch.
  const interiorCallPath = join(dir, "call-interior.hex");
  writeFileSync(interiorCallPath, DIRECT_CALL.replace("call 0x2000", "call 0x3004"), "utf8");

  const ambigWrite = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", ambigCallPath]);
  assert.equal(ambigWrite.status, 1, ambigWrite.stdout + ambigWrite.stderr);
  assert.equal((JSON.parse(ambigWrite.stdout) as { code: string }).code, "branch-target-mismatch");

  const intWrite = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", interiorCallPath]);
  assert.equal(intWrite.status, 1, intWrite.stdout + intWrite.stderr);
  assert.equal((JSON.parse(intWrite.stdout) as { code: string }).code, "branch-target-mismatch");

  const goodWrite = runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", goodCallPath]);
  assert.equal(goodWrite.status, 0, goodWrite.stdout + goodWrite.stderr);

  const ambigTest = runCli(["test", "--project", proj, "--range", "leaf_main", "--source", ambigCallPath]);
  assert.equal(ambigTest.status, 1, ambigTest.stdout + ambigTest.stderr);
  assert.equal((JSON.parse(ambigTest.stdout) as { code: string }).code, "branch-target-mismatch");

  const intTest = runCli(["test", "--project", proj, "--range", "leaf_main", "--source", interiorCallPath]);
  assert.equal(intTest.status, 1, intTest.stdout + intTest.stderr);
  assert.equal((JSON.parse(intTest.stdout) as { code: string }).code, "branch-target-mismatch");

  const goodTest = runCli(["test", "--project", proj, "--range", "leaf_main", "--source", goodCallPath]);
  assert.equal(goodTest.status, 0, goodTest.stdout + goodTest.stderr);
  assert.equal((JSON.parse(goodTest.stdout) as { ok: boolean }).ok, true);

  // Placed leaf-ABI catalog range checked directly with test --project --range cat_ws --source.
  const wsProj = join(dir, "ws-proj");
  const wsBundle = join(ROOT, "catalog/json/skip_ws@0.0.0/x86_64");
  const wsCreated = runCli([
    "create", wsProj,
    "--range", "leaf_main:4096:64",
    "--range", "cat_ws:8192:64",
    "--leaf", "31 c0 c3",
  ]);
  assert.equal(wsCreated.status, 0, wsCreated.stdout + wsCreated.stderr);
  assert.equal(runCli(["catalog", "place", "--project", wsProj, "--bundle", wsBundle, "--range", "cat_ws"]).status, 0);
  const catCodePath = join(wsBundle, "code.hex");
  const catOkTest = runCli(["test", "--project", wsProj, "--range", "cat_ws", "--source", catCodePath]);
  assert.equal(catOkTest.status, 0, catOkTest.stdout + catOkTest.stderr);
  const catCode = readFileSync(catCodePath, "utf8");
  const catBadPath = join(dir, "cat-bad.hex");
  writeFileSync(catBadPath, catCode.replace("; jae done", "; jae loop"), "utf8");
  const catBadTest = runCli(["test", "--project", wsProj, "--range", "cat_ws", "--source", catBadPath]);
  assert.equal(catBadTest.status, 1, catBadTest.stdout + catBadTest.stderr);
  assert.equal((JSON.parse(catBadTest.stdout) as { code: string }).code, "branch-target-mismatch");
});
