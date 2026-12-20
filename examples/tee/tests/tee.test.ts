import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_TEE = gnuBin("tee");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "tee.hex"), "tee");
});

after(() => {
  example.cleanup();
});

test("tee verifies as 618-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 618);
  assert.equal(example.codeBytes, 442);
});

test("tee with no files copies stdin (including binary and empty) like GNU tee", () => {
  const inputs: Buffer[] = [
    Buffer.from(""),
    Buffer.from("hello world\n"),
    Buffer.from([0x00, 0x01, 0xff, 0x0a, 0x7f, 0x80]),
    Buffer.alloc(20000, 0x41),
  ];
  for (const input of inputs) {
    const ours = runBin(example.binPath, [], { input });
    const gnu = runBin(GNU_TEE, [], { input });
    assert.equal(ours.status, gnu.status);
    assert.deepEqual(ours.stdout, gnu.stdout);
    assert.equal(ours.stderrText, gnu.stderrText);
  }
});

test("tee writes multiple files, supports -a append and --, matching GNU tee", () => {
  const d1 = mkdtempSync(join(tmpdir(), "tee-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "tee-gnu-"));
  try {
    const payload = Buffer.from("line1\nline2\n");
    const r1 = runBin(example.binPath, [join(d1, "a"), join(d1, "b")], { input: payload });
    const r2 = runBin(GNU_TEE, [join(d2, "a"), join(d2, "b")], { input: payload });
    assert.equal(r1.status, r2.status);
    assert.deepEqual(r1.stdout, r2.stdout);
    assert.deepEqual(readFileSync(join(d1, "a")), readFileSync(join(d2, "a")));
    assert.deepEqual(readFileSync(join(d1, "b")), readFileSync(join(d2, "b")));

    // Append mode (-a)
    const extra = Buffer.from("line3\n");
    const a1 = runBin(example.binPath, ["-a", join(d1, "a")], { input: extra });
    const a2 = runBin(GNU_TEE, ["-a", join(d2, "a")], { input: extra });
    assert.equal(a1.status, a2.status);
    assert.deepEqual(a1.stdout, a2.stdout);
    assert.deepEqual(readFileSync(join(d1, "a")), readFileSync(join(d2, "a")));

    // Truncate existing file without -a
    writeFileSync(join(d1, "t"), "old-longer-content");
    writeFileSync(join(d2, "t"), "old-longer-content");
    const t1 = runBin(example.binPath, [join(d1, "t")], { input: "new" });
    const t2 = runBin(GNU_TEE, [join(d2, "t")], { input: "new" });
    assert.equal(t1.status, t2.status);
    assert.deepEqual(readFileSync(join(d1, "t")), readFileSync(join(d2, "t")));
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("tee continues to stdout and valid files on open error, and rejects bad flags", () => {
  const d1 = mkdtempSync(join(tmpdir(), "tee-err-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "tee-err-gnu-"));
  try {
    const r1 = runBin(example.binPath, ["/nonexistent-dir-xyz/f", join(d1, "ok")], { input: "keep\n" });
    const r2 = runBin(GNU_TEE, ["/nonexistent-dir-xyz/f", join(d2, "ok")], { input: "keep\n" });
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.equal(r1.stdoutText, r2.stdoutText);
    assert.ok(r1.stderrText.length > 0);
    assert.deepEqual(readFileSync(join(d1, "ok")), readFileSync(join(d2, "ok")));

    const b1 = runBin(example.binPath, ["-z"], { input: "x" });
    const b2 = runBin(GNU_TEE, ["-z"], { input: "x" });
    assert.equal(b1.status, b2.status);
    assert.equal(b1.status, 1);
    assert.ok(b1.stderrText.length > 0);
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});
