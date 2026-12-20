import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_SORT = gnuBin("sort");
const C_ENV = { ...process.env, LC_ALL: "C" };

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "sort.hex"), "sort");
});

after(() => {
  example.cleanup();
});

test("sort verifies as 1524-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1524);
  assert.equal(example.codeBytes, 1348);
});

test("sort default, -r, -n, -u, combinations, and edge cases match GNU sort (LC_ALL=C)", () => {
  const cases: { args: string[]; input: string }[] = [
    { args: [], input: "" },
    { args: [], input: "only\n" },
    { args: [], input: "cherry\napple\nbanana\napple\n" },
    { args: ["-r"], input: "cherry\napple\nbanana\n" },
    { args: ["-u"], input: "b\na\nb\nc\na\n" },
    { args: ["-ru"], input: "b\na\nb\nc\na\n" },
    { args: ["-n"], input: "10\n2\n-5\n0\nabc\n2\n-100\n42\n" },
    { args: ["-rn"], input: "10\n2\n-5\n0\nabc\n42\n" },
    { args: ["-nu"], input: "01\n1\n2\n-3\n-3\n" },
    { args: [], input: "b\na" },
    { args: [], input: "\n\nb\n\na\n" },
    { args: ["-n"], input: "  10\n\t2\n  -1\n0\n" },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input, env: C_ENV });
    const gnu = runBin(GNU_SORT, c.args, { input: c.input, env: C_ENV });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(c.args)}`);
  }
});

test("sort handles multiple files and larger inputs like GNU sort", () => {
  const dir = mkdtempSync(join(tmpdir(), "sort-test-"));
  try {
    const f1 = join(dir, "f1");
    const f2 = join(dir, "f2");
    writeFileSync(f1, "delta\nalpha\n");
    writeFileSync(f2, "charlie\nbravo");
    const ours = runBin(example.binPath, [f1, f2], { env: C_ENV });
    const gnu = runBin(GNU_SORT, [f1, f2], { env: C_ENV });
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.stdoutText, gnu.stdoutText);

    // 200 pseudo-random lines
    const big = Array.from({ length: 200 }, (_, i) => `${(i * 73 + 17) % 199}`).join("\n") + "\n";
    const b1 = runBin(example.binPath, ["-n"], { input: big, env: C_ENV });
    const b2 = runBin(GNU_SORT, ["-n"], { input: big, env: C_ENV });
    assert.equal(b1.status, b2.status);
    assert.equal(b1.stdoutText, b2.stdoutText);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("sort -s and -u do not tie-break equal numeric keys like GNU sort", () => {
  const cases: { args: string[]; input: string }[] = [
    { args: ["-ns"], input: "1\n01\n" },
    { args: ["-nu"], input: "1\n01\n" },
    { args: ["-rns"], input: "1\n01\n" },
    { args: ["-rnu"], input: "1\n01\n" },
    { args: ["-ns"], input: "abc\n0\n" },
    { args: ["-nu"], input: "abc\n0\n" },
    { args: ["-n"], input: "1\n01\n" },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input, env: C_ENV });
    const gnu = runBin(GNU_SORT, c.args, { input: c.input, env: C_ENV });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(c.args)} on ${JSON.stringify(c.input)}`);
  }
});

test("sort handles 524289 empty lines without overflowing line tables", () => {
  const manyEmpty = Buffer.alloc(524_289, 0x0a);
  const ours = runBin(example.binPath, [], { input: manyEmpty, env: C_ENV, timeout: 15_000 });
  const gnu = runBin(GNU_SORT, [], { input: manyEmpty, env: C_ENV, timeout: 15_000 });
  assert.equal(ours.status, gnu.status);
  assert.equal(ours.status, 0);
  assert.equal(ours.stdout.length, gnu.stdout.length);
  assert.deepEqual(ours.stdout, gnu.stdout);
});

test("sort exits 2 with stderr on invalid option or missing file like GNU sort", () => {
  for (const args of [["-Q"], ["/no/such/sort/input"]]) {
    const ours = runBin(example.binPath, args, { env: C_ENV });
    const gnu = runBin(GNU_SORT, args, { env: C_ENV });
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.status, 2);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
