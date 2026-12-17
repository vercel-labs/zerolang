import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_LS = gnuBin("ls");
const C_LOCALE = { ...process.env, LC_ALL: "C" };

let example: LoadedExample;
let work: string;

// GNU names itself in diagnostics, and the reference may be a gnu-prefixed
// binary, so the program name is normalised before stderr is compared.
const REF_NAME = GNU_LS.split("/").pop() ?? "ls";
function normalise(text: string): string {
  return text.split(GNU_LS).join("ls").split(REF_NAME).join("ls");
}

before(() => {
  example = loadVerifiedExample(join(DIR, "ls.hex"), "ls");
  work = mkdtempSync(join(tmpdir(), "ls-example-"));
  for (const name of ["b", "a", "C", "z z", ".hidden"]) {
    writeFileSync(join(work, name), "");
  }
  for (const dir of ["d1", "d2", "empty"]) {
    mkdirSync(join(work, dir));
  }
  for (const name of ["inner", "another"]) {
    writeFileSync(join(work, "d1", name), "");
  }
});

after(() => {
  example.cleanup();
  rmSync(work, { recursive: true, force: true });
});

function compare(args: readonly string[]): void {
  const ours = runBin(example.binPath, args, { cwd: work, env: C_LOCALE });
  const gnu = runBin(GNU_LS, args, { cwd: work, env: C_LOCALE });
  assert.equal(ours.stdoutText, gnu.stdoutText, `stdout differs for ${JSON.stringify(args)}`);
  assert.equal(ours.status, gnu.status, `status differs for ${JSON.stringify(args)}`);
  assert.equal(normalise(ours.stderrText), normalise(gnu.stderrText), `stderr differs for ${JSON.stringify(args)}`);
}

test("ls verifies as 1764-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1764);
  assert.equal(example.codeBytes, 1588);
  assert.deepEqual(example.oracles, ["objdump", "llvm-mc"]);
});

test("ls lists the working directory sorted by byte value, one name per line", () => {
  compare([]);
  const ours = runBin(example.binPath, [], { cwd: work, env: C_LOCALE });
  assert.equal(ours.stdoutText, "C\na\nb\nd1\nd2\nempty\nz z\n");
});

test("ls hides dot entries like GNU ls without -a", () => {
  const ours = runBin(example.binPath, [], { cwd: work, env: C_LOCALE });
  assert.ok(!ours.stdoutText.includes(".hidden"));
});

test("ls lists a named directory and matches a trailing slash like GNU ls", () => {
  compare(["d1"]);
  compare(["d1/"]);
  compare([join(work, "d1")]);
  compare(["empty"]);
  assert.equal(runBin(example.binPath, ["d1"], { cwd: work, env: C_LOCALE }).stdoutText, "another\ninner\n");
});

test("ls prints plain file operands as given like GNU ls", () => {
  compare(["a"]);
  compare(["z z"]);
  compare(["b", "a"]);
});

test("ls sorts operands and puts files before directories like GNU ls", () => {
  compare(["d1", "a"]);
  compare(["d2", "d1"]);
  compare(["empty", "d1"]);
});

test("ls reports operands it cannot access and exits 2 like GNU ls", () => {
  compare(["nosuch"]);
  compare(["no such"]);
  compare(["d1", "nosuch"]);
  compare([""]);
  const ours = runBin(example.binPath, ["nosuch"], { cwd: work, env: C_LOCALE });
  assert.equal(ours.status, 2);
  assert.equal(ours.stderrText, "ls: cannot access 'nosuch': No such file or directory\n");
});
