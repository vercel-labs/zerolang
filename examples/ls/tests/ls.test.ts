import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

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
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "ls.hex"), "ls");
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

test("ls verifies as 1898-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1898);
  assert.equal(example.codeBytes, 1722);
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

test("ls bounds copies into the 64 KiB name pool, operand table, and error buffer", () => {
  const overflowDir = mkdtempSync(join(tmpdir(), "ls-pool-overflow-"));
  try {
    // 400 files * 200-byte names (~80 KiB > 64 KiB pool) must not overflow into entry records.
    for (let i = 0; i < 400; i++) {
      writeFileSync(join(overflowDir, String(i).padStart(4, "0") + "_" + "a".repeat(195)), "");
    }
    const big = runBin(example.binPath, [overflowDir], { env: C_LOCALE });
    assert.equal(big.signal, null);
    assert.equal(big.status, 0);
    const lines = big.stdoutText.trimEnd().split("\n");
    assert.equal(lines.length, 326);
    for (const line of lines) {
      assert.equal(line.length, 200);
    }

    // Long nonexistent operand must print cleanly without clobbering adjacent frame constants.
    const longMissing = "x".repeat(200);
    const errRes = runBin(example.binPath, [longMissing, "d1"], { cwd: work, env: C_LOCALE });
    assert.equal(errRes.signal, null);
    assert.equal(errRes.status, 2);
    assert.equal(errRes.stderrText, `ls: cannot access '${longMissing}': No such file or directory\n`);
    assert.equal(errRes.stdoutText, "d1:\nanother\ninner\n");

    // More than 256 operands must cap at the operand table size without overflowing the stack frame.
    const many = Array.from({ length: 300 }, () => "a");
    const manyRes = runBin(example.binPath, many, { cwd: work, env: C_LOCALE });
    assert.equal(manyRes.signal, null);
    assert.equal(manyRes.status, 0);
    assert.equal(manyRes.stdoutText.trimEnd().split("\n").length, 256);
  } finally {
    rmSync(overflowDir, { recursive: true, force: true });
  }
});
