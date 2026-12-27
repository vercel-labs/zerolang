import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import { cli, ROOT } from "./harness.ts";

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("compiler-emitted 12..15B canonical multi-byte NOPs pass verify-leaf, lint, slice, and index", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-mb-nop-"));
  try {
    const hexPath = join(dir, "leaf.hex");
    // Leaf with 13-byte and 15-byte canonical multi-byte NOP alignment padding.
    writeFileSync(
      hexPath,
      [
        "0000: 31 c0                                        ; xor eax, eax",
        "0002: 66 66 66 66 2e 0f 1f 84 00 00 00 00 00       ; 13B alignment nop",
        "000f: 66 66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 ; 15B alignment nop",
        "001e: c3                                           ; ret",
        "",
      ].join("\n"),
    );

    const v = runCli(["verify-leaf", "--file", hexPath]);
    assert.equal(v.status, 0, `verify-leaf failed: ${v.stdout} ${v.stderr}`);
    const vJson = JSON.parse(v.stdout) as { ok: boolean; instructions: number | unknown[] };
    assert.equal(vJson.ok, true);
    const insnCount = Array.isArray(vJson.instructions) ? vJson.instructions.length : vJson.instructions;
    assert.equal(insnCount, 4);

    const l = runCli(["lint", "--file", hexPath]);
    assert.equal(l.status, 0, `lint failed: ${l.stdout} ${l.stderr}`);
    assert.equal((JSON.parse(l.stdout) as { ok: boolean }).ok, true);

    const s = runCli(["slice", "--file", hexPath, "--lines", "1..4", "--with-disasm"]);
    assert.equal(s.status, 0, `slice failed: ${s.stdout} ${s.stderr}`);
    const sJson = JSON.parse(s.stdout) as { ok: boolean; lines: Array<{ decoded?: string }> };
    assert.equal(sJson.ok, true);
    assert.equal(sJson.lines[1]?.decoded, "nop");
    assert.equal(sJson.lines[2]?.decoded, "nop");

    const idx = runCli(["index", "--file", hexPath]);
    assert.equal(idx.status, 0, `index failed: ${idx.stdout} ${idx.stderr}`);
    assert.equal((JSON.parse(idx.stdout) as { ok: boolean }).ok, true);

    // Negative: 16-byte overlong NOP must still fail closed.
    const badPath = join(dir, "overlong.hex");
    writeFileSync(
      badPath,
      [
        "0000: 66 66 66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 ; 16B overlong nop",
        "0010: c3                                              ; ret",
        "",
      ].join("\n"),
    );
    const vb = runCli(["verify-leaf", "--file", badPath]);
    assert.equal(vb.status, 1, `expected refusal for 16B nop: ${vb.stdout}`);
    assert.equal((JSON.parse(vb.stdout) as { ok: boolean; code: string }).code, "opcode-not-allowed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
