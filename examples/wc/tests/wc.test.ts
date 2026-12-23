import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_WC = gnuBin("wc");

let example: LoadedExample;
let work: string;

// GNU names itself in diagnostics, and the reference may be a gnu-prefixed
// binary, so the program name is normalised before stderr is compared.
const REF_NAME = GNU_WC.split("/").pop() ?? "wc";
function normalise(text: string): string {
  return text.split(GNU_WC).join("wc").split(REF_NAME).join("wc");
}

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "wc.hex"), "wc");
  work = mkdtempSync(join(tmpdir(), "wc-example-"));
  writeFileSync(join(work, "f1"), "a b\ncc\n");
  writeFileSync(join(work, "f2"), "x");
  writeFileSync(join(work, "empty"), "");
  writeFileSync(join(work, "wide"), "z".repeat(3000000));
  mkdirSync(join(work, "sub"));
});

after(() => {
  example.cleanup();
  rmSync(work, { recursive: true, force: true });
});

function compare(args: readonly string[], input?: string): void {
  const ours = runBin(example.binPath, args, { input });
  const gnu = runBin(GNU_WC, args, { input });
  assert.equal(ours.stdoutText, gnu.stdoutText, `stdout differs for ${JSON.stringify(args)}`);
  assert.equal(ours.status, gnu.status, `status differs for ${JSON.stringify(args)}`);
  assert.equal(normalise(ours.stderrText), normalise(gnu.stderrText), `stderr differs for ${JSON.stringify(args)}`);
}

test("wc verifies as 1901-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1901);
  assert.equal(example.codeBytes, 1725);
  assert.deepEqual(example.oracles, ["objdump", "llvm-mc"]);
});

test("wc counts stdin bytes, words and lines in seven columns like GNU wc", () => {
  compare([], "a b\ncc\n");
  compare([], "");
  assert.equal(runBin(example.binPath, [], { input: "a b\ncc\n" }).stdoutText, "      2       3       7\n");
});

test("wc counts one file with a field width taken from its largest count", () => {
  compare([join(work, "f1")]);
  compare([join(work, "empty")]);
  compare([join(work, "wide")]);
  assert.equal(runBin(example.binPath, [join(work, "f1")]).stdoutText, `2 3 7 ${join(work, "f1")}\n`);
});

test("wc totals several inputs and widens the columns like GNU wc", () => {
  compare([join(work, "f1"), join(work, "f2")]);
  compare([join(work, "wide"), join(work, "f1")]);
  compare(["-", join(work, "f1")], "a b\ncc\n");
});

test("wc supports -l, -w and -c alone and combined like GNU wc", () => {
  for (const flags of ["-l", "-w", "-c", "-lw", "-lc", "-wc", "-lwc", "-cw"]) {
    compare([flags], "a b\ncc\n");
    compare([flags, join(work, "f1")]);
    compare([flags, join(work, "f1"), join(work, "f2")]);
  }
});

test("wc honours -- and rejects unknown options like GNU wc", () => {
  compare(["--", join(work, "f1")]);
  compare(["--", "-l"]);
  compare(["-q"]);
  compare(["-lx"]);
  assert.equal(runBin(example.binPath, ["-q"]).status, 1);
  assert.ok(runBin(example.binPath, ["-q"]).stderrText.includes("invalid option -- 'q'"));
});

test("wc reports unreadable operands and still counts the rest like GNU wc", () => {
  const missing = join(work, "nosuch");
  compare([missing]);
  compare([missing, join(work, "f1")]);
  compare([join(work, "n1"), join(work, "n2")]);
  assert.equal(runBin(example.binPath, [missing]).status, 1);
});

test("wc prints the counts of a directory and reports it like GNU wc", () => {
  compare([join(work, "sub")]);
  compare([join(work, "sub"), join(work, "f1")]);
  assert.equal(runBin(example.binPath, [join(work, "sub")]).status, 1);
});
