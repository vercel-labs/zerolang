import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { MAX_MACHO_BYTES, verifyMachOLayout } from "../src/verify/macho.ts";
import { packHexWithGaps } from "../src/verify/source-map.ts";
import { ROOT, runCli } from "./harness.ts";

const fixture = join(ROOT, "test/fixtures/arm64/macho-return.hex");
const packed = packHexWithGaps(readFileSync(fixture, "utf8"));
assert.ok(packed.ok);
const image = packed.buffer;

test("verify-macho reports a layout verdict without modifying or executing the image", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "zero-macho-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "app");
  const pack = runCli(["pack", "--file", fixture, "--out", path]);
  assert.equal(pack.status, 0, pack.stdout + pack.stderr);
  const args = ["verify-macho", "--macho", path];
  const checked = runCli(args);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);
  const report = JSON.parse(checked.stdout);
  assert.equal(report.code, "macho-layout-verified");
  assert.equal(report.scope, "layout-only");
  assert.equal(report.sha256, JSON.parse(pack.stdout).sha256);
  assert.equal(report.entry_offset, 0x300);
  assert.deepEqual(report.text, { offset: 0x300, size: 8 });
  assert.equal(report.code_signature, null);
  assert.deepEqual(readFileSync(path), image);

  assert.equal(runCli([...args, "--macho", path]).status, 2);
  assert.equal(runCli(["verify-macho", "--macho", dir]).status, 2);
  // Add LC_CODE_SIGNATURE in header padding. Only its range is checked.
  const marked = Buffer.concat([image, Buffer.alloc(16)]);
  marked.writeUInt32LE(10, 16);
  marked.writeUInt32LE(624, 20);
  marked.writeUInt32LE(32, 0x1c8); // __LINKEDIT file size
  marked.write("1d000000100000001080000010000000", 0x280, "hex");
  writeFileSync(path, marked);
  assert.deepEqual(JSON.parse(runCli(args).stdout).code_signature, { offset: 0x8010, size: 16 });
  marked.writeUInt32LE(17, 0x28c);
  writeFileSync(path, marked);
  assert.equal(runCli(args).status, 1);

  writeFileSync(path, image.subarray(0, 31));
  assert.equal(runCli(args).status, 1);
  truncateSync(path, MAX_MACHO_BYTES + 1);
  const big = runCli(args);
  assert.equal(big.status, 1);
  assert.equal(JSON.parse(big.stdout).code, "macho-layout");
});

test("Mach-O layout rejects malformed headers, unsafe mappings, invalid sections and entry points", () => {
  // Change only metadata or padding. No test edits an instruction.
  const cases: [number, number, string][] = [
    [0, 0xcafebabe, "fat image"], [4, 0x01000007, "x86"], [8, 2, "arm64e"], [12, 6, "dylib"],
    [16, 10, "command count"], [20, 0xffffffff, "table overflow"], [24, 0x220085, "executable stack"],
    [0x24, 0, "empty command"], [0x24, 71, "misaligned command"], [0x6c, 0xfffffff8, "overrun"],
    [0x84, 0x200000, "unsafe address"], [0x90, 4, "header outside text"], [0xa0, 7, "writable code"],
    [0xa8, 2, "section count"], [0xc0, 0, "owner"], [0xd8, 7, "partial word"],
    [0xe0, 0x304, "file mapping"], [0xec, 1, "relocation"], [0x128, 0, "segment overlap"],
    [0x13c, 7, "executable data"], [0x7ff0, 1, "dirty zero fill"], [0x1c8, 15, "trailing data"],
    [0x1ec, 0, "loader"], [0x218, 0, "library"], [0x240, 2, "iOS"], [0x250, 0x99, "unknown command"],
    [0x258, 0x301, "entry alignment"], [0x258, 0x308, "entry outside code"], [0x258, 0, "entry in header"],
    [0x268, 0x80000028, "duplicate entry"], [0x274, 1, "table overlap"], [0x27c, 17, "table bounds"],
  ];
  for (const [offset, value, label] of cases) {
    const changed = Buffer.from(image);
    changed.writeUInt32LE(value, offset);
    assert.equal(verifyMachOLayout(changed).ok, false, label);
  }
});
