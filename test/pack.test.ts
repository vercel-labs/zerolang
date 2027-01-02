/**
 * `zero pack`: literal hex-to-binary packing from instruction-framed `.hex` files.
 *
 * Bytes in, bytes out: comments are stripped, skipped ruler offsets become zero bytes, and
 * nothing is assembled, relocated, or rewritten.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, statSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { writePackFile } from "../src/cli/commands.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-pack-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

test("zero pack writes exact bytes from a .hex source with rulers, gaps, and comments", () => {
  const dir = fresh();
  const hexPath = join(dir, "prog.hex");
  const outPath = join(dir, "prog.bin");
  const source = [
    "; header",
    "0000: 7f 45 4c 46   ; ELF magic",
    "0004: 02 01 01 00   ; 64-bit little-endian",
    "; skip to page 1 at 0x1000",
    "1000: 31 c0         ; xor eax, eax",
    "1002: c3            ; ret",
  ].join("\n") + "\n";
  writeFileSync(hexPath, source);

  const res = runCli(["pack", "--file", hexPath, "--out", outPath]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = json(res);
  assert.equal(report.ok, true);
  assert.equal(report.code, "packed");
  assert.equal(report.bytes, 0x1003);
  assert.equal(report.gaps, 0x1000 - 8);
  assert.equal(report.executable, false);

  const written = readFileSync(outPath);
  assert.equal(written.length, 0x1003);
  assert.deepEqual(Array.from(written.subarray(0, 8)), [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
  for (let i = 8; i < 0x1000; i++) {
    assert.equal(written[i], 0, "ruler gap byte " + String(i) + " must be 0x00");
  }
  assert.deepEqual(Array.from(written.subarray(0x1000, 0x1003)), [0x31, 0xc0, 0xc3]);

  const expectedSha = "sha256:" + createHash("sha256").update(written).digest("hex");
  assert.equal(report.sha256, expectedSha);
});

test("zero pack --executable sets executable permission bits on the output binary", () => {
  const dir = fresh();
  const hexPath = join(dir, "leaf.hex");
  const outPath = join(dir, "leaf.bin");
  writeFileSync(hexPath, "0000: 31 c0 c3 ; ret 0\n");

  const res = runCli(["pack", "--file", hexPath, "--out", outPath, "--executable"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  assert.equal(json(res).executable, true);
  if (process.platform !== "win32") {
    const mode = statSync(outPath).mode & 0o777;
    assert.equal((mode & 0o111) !== 0, true, "output must have executable bits set");
  }
});

test("zero pack fails closed on bad hex, backward rulers, missing flags, unreadable input, and symlink output", () => {
  const dir = fresh();
  const outPath = join(dir, "out.bin");

  // Missing flags -> exit 2.
  assert.equal(runCli(["pack"]).status, 2);
  assert.equal(runCli(["pack", "--file", join(dir, "a.hex")]).status, 2);
  assert.equal(runCli(["pack", "--out", outPath]).status, 2);

  // Unreadable input -> exit 2.
  assert.equal(runCli(["pack", "--file", join(dir, "missing.hex"), "--out", outPath]).status, 2);

  // Bad hex -> exit 1.
  const badHex = join(dir, "bad.hex");
  writeFileSync(badHex, "0000: zz 90\n");
  const badRes = runCli(["pack", "--file", badHex, "--out", outPath]);
  assert.equal(badRes.status, 1);
  assert.equal(json(badRes).ok, false);

  // Backward ruler -> exit 1 with ruler-backwards.
  const backHex = join(dir, "back.hex");
  writeFileSync(backHex, "0004: 90 90\n0002: c3\n");
  const backRes = runCli(["pack", "--file", backHex, "--out", outPath]);
  assert.equal(backRes.status, 1);
  assert.equal(json(backRes).code, "ruler-backwards");

  // Symlink output path -> refused (exit 1).
  const realTarget = join(dir, "real.bin");
  writeFileSync(realTarget, "keep");
  const symOut = join(dir, "sym.bin");
  symlinkSync(realTarget, symOut);
  const okHex = join(dir, "ok.hex");
  writeFileSync(okHex, "0000: 31 c0 c3\n");
  const symRes = runCli(["pack", "--file", okHex, "--out", symOut]);
  assert.equal(symRes.status, 1);
  assert.equal(json(symRes).code, "symlink-refused");
  assert.equal(readFileSync(realTarget, "utf8"), "keep", "symlink target must not be overwritten");

  // Dangling symlink output path -> refused with symlink-refused and target not created.
  const missingTarget = join(dir, "dangling-target.bin");
  const danglingSym = join(dir, "dangling.bin");
  symlinkSync(missingTarget, danglingSym);
  const danglingRes = runCli(["pack", "--file", okHex, "--out", danglingSym, "--executable"]);
  assert.equal(danglingRes.status, 1);
  assert.equal(json(danglingRes).code, "symlink-refused");
  let targetCreated = true;
  try {
    statSync(missingTarget);
  } catch {
    targetCreated = false;
  }
  assert.equal(targetCreated, false, "dangling symlink target must not be created");
});

test("zero pack refuses oversized and non-regular --file inputs without reading unboundedly", () => {
  const dir = fresh();
  const outPath = join(dir, "out.bin");

  // Oversized sparse regular file (> 16 MiB) -> refused before reading whole file.
  const hugeHex = join(dir, "huge.hex");
  writeFileSync(hugeHex, "0000: 31 c0 c3\n");
  truncateSync(hugeHex, 16 * 1024 * 1024 + 1);
  const hugeRes = runCli(["pack", "--file", hugeHex, "--out", outPath]);
  assert.equal(hugeRes.status, 1, hugeRes.stdout + hugeRes.stderr);
  assert.equal(json(hugeRes).code, "file-too-large");

  // Non-regular FIFO input -> refused without hanging.
  if (process.platform !== "win32") {
    const fifoPath = join(dir, "in.fifo");
    const mk = spawnSync("mkfifo", [fifoPath]);
    if (mk.status === 0) {
      const fifoRes = runCli(["pack", "--file", fifoPath, "--out", outPath]);
      assert.equal(fifoRes.status, 2);
      assert.match(fifoRes.stderr, /cannot read|not a regular file/);
    }
  }
});

test("writePackFile refuses live and dangling symlink outputs when O_NOFOLLOW is 0", () => {
  const dir = fresh();
  const payload = Buffer.from([0x31, 0xc0, 0xc3]);

  // Regular new file and overwrite succeed when O_NOFOLLOW is 0.
  const regularOut = join(dir, "regular.bin");
  assert.deepEqual(writePackFile(regularOut, payload, false, 0), { ok: true });
  assert.deepEqual(readFileSync(regularOut), payload);
  const updated = Buffer.from([0x90, 0xc3]);
  assert.deepEqual(writePackFile(regularOut, updated, false, 0), { ok: true });
  assert.deepEqual(readFileSync(regularOut), updated);

  // Live symlink output is refused before openSync and target is untouched.
  const realTarget = join(dir, "target.bin");
  writeFileSync(realTarget, "keep");
  const liveSym = join(dir, "live-sym.bin");
  symlinkSync(realTarget, liveSym);
  const liveRes = writePackFile(liveSym, payload, false, 0);
  assert.equal(liveRes.ok, false);
  if (liveRes.ok === false) {
    assert.equal(liveRes.code, "symlink-refused");
  }
  assert.equal(readFileSync(realTarget, "utf8"), "keep");

  // Dangling symlink output is refused before openSync and missing target is not created.
  const missingTarget = join(dir, "missing-target.bin");
  const danglingSym = join(dir, "dangling-sym.bin");
  symlinkSync(missingTarget, danglingSym);
  const danglingRes = writePackFile(danglingSym, payload, true, 0);
  assert.equal(danglingRes.ok, false);
  if (danglingRes.ok === false) {
    assert.equal(danglingRes.code, "symlink-refused");
  }
  let created = true;
  try {
    statSync(missingTarget);
  } catch {
    created = false;
  }
  assert.equal(created, false);
});
