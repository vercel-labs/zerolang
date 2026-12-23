import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { restoreProjectFileText } from "../src/cli/commands.ts";
import { runCli } from "./harness.ts";

/** Counts the `0x0a` bytes of the input. Accepted by the verifier as a leaf. */
const COUNT_LINES: string = [
  "0000: 31 c0            ; xor eax, eax",
  "0002: 48 85 f6         ; test rsi, rsi",
  "0005: 74 16            ; jz 001d",
  "0007: 31 d2            ; xor edx, edx",
  "0009: 0f b6 0c 17      ; movzx ecx, byte [rdi+rdx]",
  "000d: 80 f9 0a         ; cmp cl, 0x0a",
  "0010: 75 03            ; jne 0015",
  "0012: 48 ff c0         ; inc rax",
  "0015: 48 ff c2         ; inc rdx",
  "0018: 48 39 f2         ; cmp rdx, rsi",
  "001b: 72 ec            ; jb 0009",
  "001d: c3               ; ret",
].join("\n");

const INTENT = "# Intent\n\nCount the newline bytes of stdin.\n";
const CASES = JSON.stringify(
  {
    cases: [
      { name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 },
      { name: "two", stdin_hex: "610a620a", stdout: "2\n", exit: 0 },
    ],
  },
  null,
  2,
);

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-template-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

function newProject(): string {
  const dir = fresh();
  const created = runCli(["new", dir]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  return dir;
}

function writeFiles(leaf: string, cases: string = CASES): { leafFile: string; intentFile: string; testsFile: string } {
  // The author's own files live outside the project: a write replaces the criteria it
  // names, and a working `intent.md` that no longer matches the accepted revision is
  // refused as a hand edit.
  const work = mkdtempSync(join(tmpdir(), "zerolang-author-"));
  const leafFile = join(work, "leaf.hex");
  const intentFile = join(work, "intent.md");
  const testsFile = join(work, "cases.json");
  writeFileSync(leafFile, leaf + "\n");
  writeFileSync(intentFile, INTENT);
  writeFileSync(testsFile, cases + "\n");
  return { leafFile, intentFile, testsFile };
}

test("new publishes a skeleton and reports the starter it placed", () => {
  const dir = fresh();
  const created = runCli(["new", dir]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const report = json(created);
  assert.equal(report.ok, true);
  assert.equal(report.template, "elf64-pie");
  assert.equal(report.range_id, "leaf_main");
  assert.equal(report.range_offset, 4352);
  assert.equal(report.range_capacity, 128);
  assert.equal(report.used_length, 4);
  assert.equal(report.starter_hex, "48 89 f0 c3");
  assert.equal(report.bytes, 8192);
  assert.match(String(report.revision), /^sha256:[0-9a-f]{64}$/);
  assert.match(String(report.next), /^zero write --project /);

  assert.equal(existsSync(join(dir, "app")), true);
  assert.equal(existsSync(join(dir, "intent.md")), true);
  assert.equal(existsSync(join(dir, "tests", "public.json")), true);

  const project = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { range_id: string; file_offset: number; capacity: number; used_length: number }[];
  };
  assert.equal(project.ranges.length, 1);
  assert.equal(project.ranges[0]?.range_id, "leaf_main");
  assert.equal(project.ranges[0]?.file_offset, 4352);
  assert.equal(project.ranges[0]?.capacity, 128);
  assert.equal(project.ranges[0]?.used_length, 4);

  // The skeleton ships without cases, so the starter verifies and the project is accepted
  // before the author has written anything.
  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  assert.equal(json(tested).recorded_cases, 0);
});

test("new refuses a directory that already holds a project", () => {
  const dir = newProject();
  const again = runCli(["new", dir]);
  assert.equal(again.status, 1);
  assert.equal(json(again).code, "exists");
});

test("new refuses an unknown template", () => {
  const dir = fresh();
  const created = runCli(["new", dir, "--template", "nope"]);
  assert.equal(created.status, 2);
  assert.match(created.stderr, /no template named nope/);
  assert.equal(existsSync(join(dir, "project.json")), false);
});

test("write replaces the range, records its length, and publishes a revision", () => {
  const dir = newProject();
  const before = readFileSync(join(dir, "app"));
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const report = json(written);
  assert.equal(report.used_length, 30);
  assert.match(String(report.revision), /^sha256:[0-9a-f]{64}$/);

  const project = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { used_length: number }[];
  };
  assert.equal(project.ranges[0]?.used_length, 30);

  const after = readFileSync(join(dir, "app"));
  assert.equal(after.length, before.length);
  for (let i = 0; i < 4352; i++) {
    assert.equal(after[i], before[i], `byte ${i} outside the range changed`);
  }
  const leafBytes: number[] = [];
  for (const line of COUNT_LINES.split("\n")) {
    const body = (line.split(";")[0] as string).replace(/^[0-9a-f]+:\s*/, "").trim();
    for (const piece of body.split(/\s+/)) {
      leafBytes.push(Number.parseInt(piece, 16));
    }
  }
  assert.equal(leafBytes.length, 30);
  for (let i = 0; i < leafBytes.length; i++) {
    assert.equal(after[4352 + i], leafBytes[i], `range byte ${i} does not match the leaf`);
  }

  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  const cases = json(tested).cases as { ok: boolean }[];
  assert.equal(cases.length, 2, "the write's own cases are the ones the project runs");

  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout + receipt.stderr);
});

test("write refuses bytes larger than the range and leaves the revision alone", () => {
  const dir = newProject();
  const current = json(runCli(["revisions", "--project", dir])).current;
  const tooLong = "c3".repeat(129);
  const files = writeFiles(tooLong);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 1);
  assert.equal(json(written).code, "capacity-overflow");
  assert.equal(json(runCli(["revisions", "--project", dir])).current, current);
});

test("write refuses a leaf the verifier rejects and publishes nothing", () => {
  const dir = newProject();
  const current = json(runCli(["revisions", "--project", dir])).current;
  const files = writeFiles("31 c0 48 ff c0 eb fb");
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 1);
  assert.equal(json(written).code, "non-monotone-back-edge");
  assert.equal(json(runCli(["revisions", "--project", dir])).current, current);
  const project = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { used_length: number }[];
  };
  assert.equal(project.ranges[0]?.used_length, 4, "the project file still describes the starter");
});

test("write refuses a case the new bytes do not pass", () => {
  const dir = newProject();
  const current = json(runCli(["revisions", "--project", dir])).current;
  const files = writeFiles(COUNT_LINES);
  const wrongCases = join(dir, "wrong.json");
  writeFileSync(
    wrongCases,
    JSON.stringify({ cases: [{ name: "wrong", stdin_hex: "610a", stdout: "9\n", exit: 0 }] }, null, 2),
  );
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    wrongCases,
  ]);
  assert.equal(written.status, 1);
  assert.equal(json(written).code, "case-failed");
  assert.equal(json(runCli(["revisions", "--project", dir])).current, current);
});

test("write refuses an unknown range", () => {
  const dir = newProject();
  const files = writeFiles(COUNT_LINES);
  const written = runCli(["write", "--project", dir, "--range", "nope", "--leaf-file", files.leafFile]);
  assert.equal(written.status, 1);
  assert.equal(json(written).code, "range-unknown");
});

test("an edit after a write keeps the criteria and publishes a new revision", () => {
  const dir = newProject();
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const first = json(written).revision;

  // `sub edx, edx` zeroes the counter exactly as `xor edx, edx` does, and is the same length.
  const edited = runCli([
    "edit",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--offset",
    "7",
    "--expected",
    "31 d2",
    "--new",
    "29 d2",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  assert.notEqual(json(edited).revision, first);

  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout + receipt.stderr);
});

test("an edit is refused after the intent changes, because the criteria are frozen", () => {
  const dir = newProject();
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  writeFileSync(join(dir, "intent.md"), "# Intent\n\nSomething else.\n");
  const edited = runCli([
    "edit",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--offset",
    "7",
    "--expected",
    "31 d2",
    "--new",
    "29 d2",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "receipt-untrusted");
});

test("a revision stored without criteria still loads, edits, and rolls back", () => {
  const dir = newProject();
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const first = String(json(written).revision);

  const edited = runCli([
    "edit",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--offset",
    "7",
    "--expected",
    "31 d2",
    "--new",
    "29 d2",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const second = String(json(edited).revision);

  // A snapshot written before the criteria were kept beside the image has neither file.
  for (const revision of [first, second]) {
    const snapshot = join(dir, "revisions", revision.replace("sha256:", ""));
    rmSync(join(snapshot, "intent.md"), { force: true });
    rmSync(join(snapshot, "tests"), { recursive: true, force: true });
  }

  assert.equal(runCli(["observe", "--project", dir, "--range", "leaf_main"]).status, 0);
  assert.equal(runCli(["receipt", "--project", dir]).status, 0);
  const rolled = runCli(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 0, rolled.stdout + rolled.stderr);
  assert.equal(json(rolled).intent_restored, false);
  assert.equal(json(rolled).tests_restored, false);
  const project = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { used_length: number }[];
  };
  assert.equal(project.ranges[0]?.used_length, 30);
  assert.equal(runCli(["test", "--project", dir]).status, 0);
});

test("rollback restores the range length and the criteria stored with the image", () => {
  const dir = newProject();
  const starter = runCli(["revisions", "--project", dir]);
  const starterRevision = String(json(starter).current);
  const starterIntent = readFileSync(join(dir, "intent.md"), "utf8");
  const starterTests = readFileSync(join(dir, "tests", "public.json"), "utf8");

  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  assert.notEqual(readFileSync(join(dir, "intent.md"), "utf8"), starterIntent);

  const rolled = runCli(["rollback", "--project", dir, "--to", starterRevision]);
  assert.equal(rolled.status, 0, rolled.stdout + rolled.stderr);
  assert.equal(json(rolled).intent_restored, true);
  assert.equal(json(rolled).tests_restored, true);
  assert.equal(json(rolled).revision, starterRevision);

  const project = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { used_length: number }[];
  };
  assert.equal(project.ranges[0]?.used_length, 4, "the starter leaf is four bytes");
  assert.equal(readFileSync(join(dir, "intent.md"), "utf8"), starterIntent);
  assert.equal(readFileSync(join(dir, "tests", "public.json"), "utf8"), starterTests);

  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  assert.equal(json(tested).recorded_cases, 0);
  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout + receipt.stderr);
});

test("rollback refuses a snapshot whose criteria the project no longer holds", () => {
  const dir = newProject();
  const starterRevision = String(json(runCli(["revisions", "--project", dir])).current);
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const writtenRevision = String(json(written).revision);
  const writtenIntent = readFileSync(join(dir, "intent.md"), "utf8");
  const writtenTests = readFileSync(join(dir, "tests", "public.json"), "utf8");

  // The starter snapshot has no copy of the criteria its receipt names, and the write
  // replaced the working files, so the project can no longer describe that revision.
  const snapshot = join(dir, "revisions", starterRevision.replace("sha256:", ""));
  rmSync(join(snapshot, "intent.md"), { force: true });
  rmSync(join(snapshot, "tests"), { recursive: true, force: true });

  const rolled = runCli(["rollback", "--project", dir, "--to", starterRevision]);
  assert.equal(rolled.status, 1);
  assert.equal(json(rolled).code, "receipt-untrusted");
  assert.equal(json(runCli(["revisions", "--project", dir])).current, writtenRevision, "nothing moved");
  assert.equal(readFileSync(join(dir, "intent.md"), "utf8"), writtenIntent);
  assert.equal(readFileSync(join(dir, "tests", "public.json"), "utf8"), writtenTests);
  assert.equal(runCli(["receipt", "--project", dir]).status, 0);
  assert.equal(runCli(["test", "--project", dir]).status, 0);
});

test("only the first write over a skeleton replaces the criteria", () => {
  const dir = newProject();
  const first = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    first.leafFile,
    "--intent-file",
    first.intentFile,
    "--tests-file",
    first.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const firstRevision = json(written).revision;

  // The criteria the first authored revision was accepted against are frozen: a later write
  // may change the bytes, not replace the intent or the cases.
  const second = writeFiles("31 c0 48 ff c0 c3");
  const refused = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    second.leafFile,
    "--intent-file",
    second.intentFile,
    "--tests-file",
    second.testsFile,
  ]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "criteria-frozen");
  assert.equal(readFileSync(join(dir, "intent.md"), "utf8"), INTENT);
  assert.equal(json(runCli(["revisions", "--project", dir])).current, firstRevision, "nothing moved");
});

test("a hand-edited intent.md is refused, because it is not the accepted revision's text", () => {
  const dir = newProject();
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);

  writeFileSync(join(dir, "intent.md"), "# Intent\n\nSomething the receipt never recorded.\n");
  const refused = runCli(["write", "--project", dir, "--range", "leaf_main", "--leaf-hex", "31 c0 48 ff c0 c3"]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "receipt-untrusted");
});

test("the first write refuses a planted intent.md symlink and leaves the host file alone", () => {
  const dir = newProject();
  // The host file holds the accepted revision's own text, so nothing but the link itself
  // stands between the write and the host file.
  const host = join(fresh(), "host.md");
  writeFileSync(host, readFileSync(join(dir, "intent.md"), "utf8"));
  const intentPath = join(dir, "intent.md");
  rmSync(intentPath, { force: true });
  symlinkSync(host, intentPath);
  const hostBefore = readFileSync(host, "utf8");

  const files = writeFiles(COUNT_LINES);
  const refused = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "project-symlink");
  assert.equal(readFileSync(host, "utf8"), hostBefore, "the host file keeps its bytes");
});

test("rollback refuses a criteria file that is a symlink and leaves the host file alone", () => {
  const dir = newProject();
  const starter = String(json(runCli(["revisions", "--project", dir])).current);
  const files = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    files.leafFile,
    "--intent-file",
    files.intentFile,
    "--tests-file",
    files.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const writtenRevision = json(written).revision;
  const writtenTests = readFileSync(join(dir, "tests", "public.json"), "utf8");

  const host = join(fresh(), "host.json");
  writeFileSync(host, "host\n");
  const testsPath = join(dir, "tests", "public.json");
  rmSync(testsPath, { force: true });
  symlinkSync(host, testsPath);

  const rolled = runCli(["rollback", "--project", dir, "--to", starter]);
  assert.equal(rolled.status, 1);
  assert.equal(json(rolled).code, "project-symlink");
  assert.equal(readFileSync(host, "utf8"), "host\n", "the host file keeps its bytes");
  assert.equal(json(runCli(["revisions", "--project", dir])).current, writtenRevision, "nothing moved");
  assert.equal(
    JSON.parse(readFileSync(join(dir, "project.json"), "utf8")).ranges[0].used_length,
    30,
    "the range table is put back",
  );
  assert.equal(readFileSync(join(dir, "intent.md"), "utf8"), INTENT);
  const snapshot = join(dir, "revisions", String(writtenRevision).replace("sha256:", ""));
  assert.equal(readFileSync(join(snapshot, "tests", "public.json"), "utf8"), writtenTests);
});

test("a revision's criteria cannot be rewritten for the same bytes, even from the skeleton", () => {
  const dir = newProject();
  const starter = String(json(runCli(["revisions", "--project", dir])).current);
  const first = writeFiles(COUNT_LINES);
  const written = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    first.leafFile,
    "--intent-file",
    first.intentFile,
    "--tests-file",
    first.testsFile,
  ]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const authored = String(json(written).revision);

  // A rollback to the skeleton is the one place a later write may name new criteria again.
  // The receipt that recorded the authored cases still names them, and the store keys a
  // revision by its image, so publishing those same bytes against different cases would
  // have to replace that receipt. It refuses instead.
  const rolled = runCli(["rollback", "--project", dir, "--to", starter]);
  assert.equal(rolled.status, 0, rolled.stdout + rolled.stderr);
  const thinner = writeFiles(COUNT_LINES, JSON.stringify({ cases: [] }, null, 2));
  const swapped = runCli([
    "write",
    "--project",
    dir,
    "--range",
    "leaf_main",
    "--leaf-file",
    thinner.leafFile,
    "--intent-file",
    thinner.intentFile,
    "--tests-file",
    thinner.testsFile,
  ]);
  assert.equal(swapped.status, 1);
  assert.equal(json(swapped).code, "revision-exists");
  assert.equal(json(runCli(["revisions", "--project", dir])).current, starter, "nothing moved");
  const snapshot = join(dir, "revisions", authored.replace("sha256:", ""));
  assert.equal(readFileSync(join(snapshot, "tests", "public.json"), "utf8"), CASES + "\n", "the frozen cases are still stored with the revision");
});

test("a symlinked revisions directory is refused and the host directory stays empty", () => {
  const dir = fresh();
  const host = fresh();
  symlinkSync(host, join(dir, "revisions"));
  const created = runCli(["new", dir]);
  assert.equal(created.status, 1);
  assert.equal(json(created).code, "project-symlink");
  assert.deepEqual(readdirSync(host), [], "no revision is stored outside the project");
});

test("restoring acceptance files after a failed write or rollback does not follow symlinks", () => {
  const dir = newProject();
  const host = fresh();

  // Direct restore on a file path swapped for a symlink must not write through to the target.
  const victim = join(host, "victim.md");
  writeFileSync(victim, "host-secret\n");
  const intentPath = join(dir, "intent.md");
  rmSync(intentPath, { force: true });
  symlinkSync(victim, intentPath);
  restoreProjectFileText(dir, ["intent.md"], "restored-intent\n");
  assert.equal(readFileSync(victim, "utf8"), "host-secret\n");

  // CLI rollback failure with a symlinked tests directory must not write into the external directory.
  const dir2 = newProject();
  const rev = String(json(runCli(["revisions", "--project", dir2])).current);
  const revHex = rev.replace("sha256:", "");
  const testsContent = readFileSync(join(dir2, "tests", "public.json"), "utf8");
  rmSync(join(dir2, "revisions", revHex, "tests", "public.json"));
  const hostTestsDir = fresh();
  const hostTestsFile = join(hostTestsDir, "public.json");
  writeFileSync(hostTestsFile, testsContent);
  const past = new Date(1000000000000);
  utimesSync(hostTestsFile, past, past);
  const beforeMtime = statSync(hostTestsFile).mtimeMs;
  rmSync(join(dir2, "tests"), { recursive: true, force: true });
  symlinkSync(hostTestsDir, join(dir2, "tests"));
  const appHost = join(host, "app-target");
  writeFileSync(appHost, "x");
  rmSync(join(dir2, "app"));
  symlinkSync(appHost, join(dir2, "app"));

  const rolled = runCli(["rollback", "--project", dir2, "--to", rev]);
  assert.equal(rolled.status, 1);
  assert.equal(json(rolled).code, "app-symlink");
  assert.equal(statSync(hostTestsFile).mtimeMs, beforeMtime, "external tests file was not written");
});

test("elf64-pie-arm64 template and zero new --target linux-aarch64 build, verify-elf, execute, and reject mismatched targets", () => {
  const dir = fresh();
  const created = runCli(["new", dir, "--target", "linux-aarch64"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const report = json(created);
  assert.equal(report.ok, true);
  assert.equal(report.template, "elf64-pie-arm64");
  assert.equal(report.range_id, "leaf_main");
  assert.equal(report.range_offset, 0x1100);
  assert.equal(report.range_capacity, 128);
  assert.equal(report.used_length, 8);
  assert.equal(report.starter_hex, "e0 03 01 aa c0 03 5f d6");

  // verify-elf passes in default envelope layout.
  const velf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--json"]);
  assert.equal(velf.status, 0, velf.stdout + velf.stderr);
  const vj = json(velf);
  assert.equal(vj.ok, true);

  // Execute starter leaf (returns stdin length): empty -> "0\n", "hello" -> "5\n".
  const rEmpty = runCli(["run-elf", "--elf", join(dir, "app"), "--project", dir, "--stdin-hex", "", "--json"]);
  assert.equal(rEmpty.status, 0, rEmpty.stdout + rEmpty.stderr);
  assert.equal(Buffer.from(String(json(rEmpty).stdout), "hex").toString("utf8"), "0\n");

  const rHello = runCli(["run-elf", "--elf", join(dir, "app"), "--project", dir, "--stdin-hex", "68656c6c6f", "--json"]);
  assert.equal(rHello.status, 0, rHello.stdout + rHello.stderr);
  assert.equal(Buffer.from(String(json(rHello).stdout), "hex").toString("utf8"), "5\n");

  // Write a leaf returning -42 (`movn x0, #41; ret`) and run via run-elf + public test cases.
  const negFiles = writeFiles(
    "0000: 20 05 80 92 ; movn x0, #41\n0004: c0 03 5f d6 ; ret",
    JSON.stringify({ cases: [{ name: "neg42", stdin_hex: "", stdout: "-42\n", exit: 0 }] }, null, 2),
  );
  const wrote = runCli([
    "write",
    "--project", dir,
    "--range", "leaf_main",
    "--leaf-file", negFiles.leafFile,
    "--intent-file", negFiles.intentFile,
    "--tests-file", negFiles.testsFile,
  ]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  const rNeg = runCli(["run-elf", "--elf", join(dir, "app"), "--project", dir, "--stdin-hex", "", "--json"]);
  assert.equal(rNeg.status, 0, rNeg.stdout + rNeg.stderr);
  assert.equal(Buffer.from(String(json(rNeg).stdout), "hex").toString("utf8"), "-42\n");

  // Re-verify whole ELF after write.
  const velf2 = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--json"]);
  assert.equal(velf2.status, 0, velf2.stdout + velf2.stderr);
  assert.equal(json(velf2).ok, true);

  // create --template elf64-pie-arm64 works without needing --target, and rejects mismatched --target.
  const dir2 = fresh();
  const byTemplate = runCli(["create", dir2, "--template", "elf64-pie-arm64"]);
  assert.equal(byTemplate.status, 0, byTemplate.stdout + byTemplate.stderr);
  assert.equal(json(byTemplate).template, "elf64-pie-arm64");

  const mismatched = runCli(["create", fresh(), "--template", "elf64-pie-arm64", "--target", "linux-x86_64"]);
  assert.equal(mismatched.status, 2);
});

test("elf64-pie-bti-arm64 and elf64-pie-neon-bti-arm64 verify under --bti-pac required --require-guard-gaps and run", () => {
  for (const tpl of [
    { name: "elf64-pie-bti-arm64", capacity: 128 },
    { name: "elf64-pie-neon-bti-arm64", capacity: 3840 },
  ]) {
    const dir = fresh();
    const created = runCli(["create", dir, "--template", tpl.name]);
    assert.equal(created.status, 0, created.stdout + created.stderr);
    const report = json(created);
    assert.equal(report.ok, true);
    assert.equal(report.template, tpl.name);
    assert.equal(report.range_capacity, tpl.capacity);
    assert.equal(report.starter_hex, "5f 24 03 d5 e0 03 01 aa c0 03 5f d6");

    // Passes verify-elf in default envelope layout with strict BTI/PAC and 64 KiB guard gaps.
    const velf = runCli([
      "verify-elf",
      "--elf", join(dir, "app"),
      "--project", dir,
      "--bti-pac", "required",
      "--require-guard-gaps",
      "--json",
    ]);
    assert.equal(velf.status, 0, velf.stdout + velf.stderr);
    const vj = json(velf) as {
      ok: boolean;
      elf: { hardening: { arm64_bti: boolean; arm64_pac: boolean; entry_bti: boolean; guard_gaps: boolean } };
    };
    assert.equal(vj.ok, true);
    assert.equal(vj.elf.hardening.arm64_bti, true);
    assert.equal(vj.elf.hardening.arm64_pac, true);
    assert.equal(vj.elf.hardening.entry_bti, true);
    assert.equal(vj.elf.hardening.guard_gaps, true);

    // Passes unified `zero verify --project` with strict BTI/PAC and guard gaps.
    const vproj = runCli([
      "verify",
      "--project", dir,
      "--bti-pac", "required",
      "--require-guard-gaps",
      "--json",
    ]);
    assert.equal(vproj.status, 0, vproj.stdout + vproj.stderr);
    assert.equal(json(vproj).ok, true);

    // Runs end-to-end in the built-in arm64 emulator and prints stdin length.
    const runEmpty = runCli(["run-elf", "--elf", join(dir, "app"), "--project", dir, "--stdin-hex", "", "--json"]);
    assert.equal(runEmpty.status, 0, runEmpty.stdout + runEmpty.stderr);
    assert.equal(Buffer.from(String(json(runEmpty).stdout), "hex").toString("utf8"), "0\n");

    const runHello = runCli(["run-elf", "--elf", join(dir, "app"), "--project", dir, "--stdin-hex", "68656c6c6f", "--json"]);
    assert.equal(runHello.status, 0, runHello.stdout + runHello.stderr);
    assert.equal(Buffer.from(String(json(runHello).stdout), "hex").toString("utf8"), "5\n");
  }

  // Negative 1: tampering the pinned BTI envelope at 0x1000 fails closed with `elf-envelope`.
  const tamperDir = fresh();
  assert.equal(runCli(["create", tamperDir, "--template", "elf64-pie-bti-arm64"]).status, 0);
  const appPath = join(tamperDir, "app");
  const tampered = Buffer.from(readFileSync(appPath));
  tampered[0x1000] = 0x1f;
  tampered[0x1001] = 0x20;
  tampered[0x1002] = 0x03;
  tampered[0x1003] = 0xd5; // nop instead of bti c
  const badElf = join(tamperDir, "tampered.elf");
  writeFileSync(badElf, tampered);
  const vBad = runCli(["verify-elf", "--elf", badElf, "--project", tamperDir, "--bti-pac", "required", "--json"]);
  assert.equal(vBad.status, 1);
  assert.equal(json(vBad).code, "elf-envelope");

  // Negative 2: undeclared interior `bti c` inside `leaf_main` fails `--bti-pac required` with `elf-bti-pac`.
  const interiorDir = fresh();
  assert.equal(runCli(["create", interiorDir, "--template", "elf64-pie-bti-arm64"]).status, 0);
  const interiorLeaf = writeFiles(
    "0000: 5f 24 03 d5 ; bti c\n0004: 5f 24 03 d5 ; bti c (undeclared interior)\n0008: e0 03 01 aa ; mov x0, x1\n000c: c0 03 5f d6 ; ret",
    JSON.stringify({ cases: [] }, null, 2),
  );
  const wRes = runCli([
    "write",
    "--project", interiorDir,
    "--range", "leaf_main",
    "--leaf-file", interiorLeaf.leafFile,
    "--intent-file", interiorLeaf.intentFile,
    "--tests-file", interiorLeaf.testsFile,
  ]);
  assert.equal(wRes.status, 0, wRes.stdout + wRes.stderr);
  const vInt = runCli(["verify-elf", "--elf", join(interiorDir, "app"), "--project", interiorDir, "--bti-pac", "required", "--json"]);
  assert.equal(vInt.status, 1);
  assert.equal(json(vInt).code, "elf-bti-pac");

  // Negative 3: non-BTI `elf64-pie-arm64` fails `--bti-pac required` and `--require-guard-gaps`.
  const plainDir = fresh();
  assert.equal(runCli(["create", plainDir, "--template", "elf64-pie-arm64"]).status, 0);
  const vPlainBti = runCli(["verify-elf", "--elf", join(plainDir, "app"), "--project", plainDir, "--bti-pac", "required", "--json"]);
  assert.equal(vPlainBti.status, 1);
  assert.equal(json(vPlainBti).code, "elf-bti-pac");
  const vPlainGap = runCli(["verify-elf", "--elf", join(plainDir, "app"), "--project", plainDir, "--require-guard-gaps", "--json"]);
  assert.equal(vPlainGap.status, 1);
  assert.equal(json(vPlainGap).code, "elf-guard-gap");
});
