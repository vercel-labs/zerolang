import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_CAT = gnuBin("cat");

let example: LoadedExample;
let work: string;

// GNU names itself in diagnostics, and the reference may be a gnu-prefixed
// binary, so the program name is normalised before stderr is compared.
const REF_NAME = GNU_CAT.split("/").pop() ?? "cat";
function normalise(text: string): string {
  return text.split(GNU_CAT).join("cat").split(REF_NAME).join("cat");
}

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "cat.hex"), "cat");
  work = mkdtempSync(join(tmpdir(), "cat-example-"));
  writeFileSync(join(work, "f1"), "alpha\nbeta\n");
  writeFileSync(join(work, "f2"), "gamma");
  writeFileSync(join(work, "empty"), "");
  mkdirSync(join(work, "sub"));
});

after(() => {
  example.cleanup();
  rmSync(work, { recursive: true, force: true });
});

function compare(args: readonly string[], input?: string): void {
  const ours = runBin(example.binPath, args, { input });
  const gnu = runBin(GNU_CAT, args, { input });
  assert.equal(ours.stdoutText, gnu.stdoutText, `stdout differs for ${JSON.stringify(args)}`);
  assert.equal(ours.status, gnu.status, `status differs for ${JSON.stringify(args)}`);
  assert.equal(normalise(ours.stderrText), normalise(gnu.stderrText), `stderr differs for ${JSON.stringify(args)}`);
}

test("cat verifies as 703-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 703);
  assert.equal(example.codeBytes, 527);
  assert.deepEqual(example.oracles, ["objdump", "llvm-mc"]);
});

test("cat copies stdin when it has no operands like GNU cat", () => {
  compare([], "hello\n");
  compare([], "");
  compare([], "no trailing newline");
});

test("cat copies each named file like GNU cat", () => {
  compare([join(work, "f1")]);
  compare([join(work, "f1"), join(work, "f2")]);
  compare([join(work, "empty")]);
  compare([join(work, "f2"), join(work, "empty"), join(work, "f1")]);
});

test("cat treats - as stdin and keeps operands in order like GNU cat", () => {
  compare(["-", join(work, "f1")], "q\n");
  compare([join(work, "f2"), "-"], "tail\n");
});

test("cat reports a missing file, keeps going and exits 1 like GNU cat", () => {
  const missing = join(work, "nosuch");
  compare([missing]);
  compare([missing, join(work, "f1")]);
  assert.equal(runBin(example.binPath, [missing]).status, 1);
  assert.ok(runBin(example.binPath, [missing]).stderrText.endsWith(": No such file or directory\n"));
});

test("cat reports a directory and exits 1 like GNU cat", () => {
  compare([join(work, "sub")]);
  assert.equal(runBin(example.binPath, [join(work, "sub")]).status, 1);
});

test("cat copies binary bytes unchanged", () => {
  const path = join(work, "binary");
  const bytes = Buffer.from([0x00, 0x01, 0x0a, 0x7f, 0xff, 0x41]);
  writeFileSync(path, bytes);
  const ours = runBin(example.binPath, [path]);
  assert.deepEqual(ours.stdout, bytes);
});
