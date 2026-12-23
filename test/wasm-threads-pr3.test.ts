/**
 * PR 3 tests for WebAssembly Threads & Atomics hex lab tools (`vercel-labs/zerolang#670`):
 *   1. `fmt`, `lint`, `lint-offsets`, and `offset propose` on `wasm32-threads` / `wasm64-threads`
 *      and all 4 canonical threads targets (`wasm{32,64}-{core,browser}-threads`), including
 *      0xfe atomic instructions, exact-natural-alignment lint problems, non-minimal 0xfe LEB128
 *      advisories, `atomic.fence` comment checking, and fail-closed refusal on legacy targets.
 *   2. `--experimental=hex-index` `index`, `search` (`--op atomic`, `--reads-mem`, `--writes-mem`),
 *      `slice`, and scoped `lint`, `lint-offsets`, `validate-wasm` (both `.hex` and `.wasm`),
 *      while scoped `verify-wasm-leaf` remains strictly refused fail-closed.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildWasmThreadsCorpusModule } from "../scripts/wasm-third-decoder/corpus.ts";
import { runCli } from "./harness.ts";

function toHexLines(bytes: readonly number[]): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const hex = slice.map((b) => (b & 0xff).toString(16).padStart(2, "0")).join(" ");
    lines.push(`${i.toString(16).padStart(4, "0")}: ${hex}`);
  }
  return lines.join("\n") + "\n";
}

test("fmt, lint, lint-offsets, and offset propose support wasm32/wasm64 threads and catch atomic lint issues", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr3-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // Valid wasm32-threads instruction stream: i32.const 0; i32.const 1; i32.atomic.rmw.add a=2 o=0; drop; atomic.fence; end
  const validHex = [
    "0000: 41 00             ; i32.const 0",
    "0002: 41 01             ; i32.const 1",
    "0004: fe 1e 02 00       ; i32.atomic.rmw.add align=2 offset=0",
    "0008: 1a                ; drop",
    "0009: fe 03 00          ; atomic.fence",
    "000c: 0b                ; end",
    "",
  ].join("\n");
  const validPath = join(dir, "valid32.hex");
  writeFileSync(validPath, validHex, "utf8");

  // 1. fmt + lint + lint-offsets accept under wasm32-threads / wasm32-core-threads
  for (const target of ["wasm32-threads", "wasm32-core-threads", "wasm32-browser-threads"]) {
    const rFmt = runCli(["fmt", "--file", validPath, "--target", target]);
    assert.equal(rFmt.status, 0, `fmt ${target}: ${rFmt.stdout}${rFmt.stderr}`);

    const rLint = runCli(["lint", "--file", validPath, "--target", target]);
    assert.equal(rLint.status, 0, `lint ${target}: ${rLint.stdout}${rLint.stderr}`);
    const lintJson = JSON.parse(rLint.stdout) as { ok: boolean; problems: unknown[]; advisories: unknown[] };
    assert.equal(lintJson.ok, true);
    assert.equal(lintJson.problems.length, 0);
    assert.equal(lintJson.advisories.length, 0);

    const rOff = runCli(["lint-offsets", "--file", validPath, "--target", target]);
    assert.equal(rOff.status, 0, `lint-offsets ${target}: ${rOff.stdout}${rOff.stderr}`);
  }

  // 2. Negative: legacy wasm32 target refuses 0xfe instructions fail-closed
  assert.equal(runCli(["fmt", "--file", validPath, "--target", "wasm32"]).status, 1);
  assert.equal(runCli(["lint", "--file", validPath, "--target", "wasm32"]).status, 1);

  // 3. wasm64-threads 64-bit memarg offset (> 2^32: 0x1_0000_0000 = 80 80 80 80 10)
  const valid64Hex = [
    "0000: 42 00                         ; i64.const 0",
    "0002: fe 11 03 80 80 80 80 10       ; i64.atomic.load align=3 offset=4294967296",
    "000a: 1a                            ; drop",
    "000b: 0b                            ; end",
    "",
  ].join("\n");
  const valid64Path = join(dir, "valid64.hex");
  writeFileSync(valid64Path, valid64Hex, "utf8");
  assert.equal(runCli(["lint", "--file", valid64Path, "--target", "wasm64-threads"]).status, 0);
  assert.equal(runCli(["lint", "--file", valid64Path, "--target", "wasm64-core-threads"]).status, 0);
  // Negative: wasm32-threads rejects 64-bit memarg offset > 2^32
  assert.equal(runCli(["lint", "--file", valid64Path, "--target", "wasm32-threads"]).status, 1);

  // 4. Atomic alignment problem + non-minimal 0xfe LEB128 advisory + comment disagreement
  const badAlignHex = [
    "0000: 41 00             ; i32.const 0",
    "0002: fe 10 01 00       ; i32.atomic.load wrong align=1 (wants 2)",
    "0006: fe 83 00 00       ; atomic.fence non-minimal sub-opcode LEB",
    "000a: 0b                ; end",
    "",
  ].join("\n");
  const badAlignPath = join(dir, "bad-align.hex");
  writeFileSync(badAlignPath, badAlignHex, "utf8");
  const rBadAlign = runCli(["lint", "--file", badAlignPath, "--target", "wasm32-threads"]);
  assert.equal(rBadAlign.status, 1);
  const badJson = JSON.parse(rBadAlign.stdout) as {
    problems: { code: string }[];
    advisories: { code: string }[];
  };
  assert.ok(badJson.problems.some((p) => p.code === "wasm-atomic-alignment-mismatch"), rBadAlign.stdout);
  assert.ok(badJson.advisories.some((a) => a.code === "long-encoding"), rBadAlign.stdout);

  // Comment mismatch on `atomic.fence`
  const badCommentPath = join(dir, "bad-comment.hex");
  writeFileSync(badCommentPath, "0000: 01 ; atomic.fence\n", "utf8");
  const rBadComment = runCli(["lint", "--file", badCommentPath, "--target", "wasm32-threads"]);
  assert.equal(rBadComment.status, 1);
  assert.ok(
    (JSON.parse(rBadComment.stdout) as { problems: { code: string }[] }).problems.some(
      (p) => p.code === "comment-disagreement",
    ),
    rBadComment.stdout,
  );

  // 5. offset propose on 0xfe instruction stream (replace rmw.add -> rmw.sub; reject unaligned interior edit)
  const rPropOk = runCli([
    "offset",
    "propose",
    "--file",
    validPath,
    "--at",
    "4",
    "--expected",
    "fe 1e 02 00",
    "--new",
    "fe 25 02 00",
    "--target",
    "wasm32-threads",
    "--json",
  ]);
  assert.equal(rPropOk.status, 0, rPropOk.stdout + rPropOk.stderr);
  assert.equal((JSON.parse(rPropOk.stdout) as { ok: boolean }).ok, true);

  // Negative: interior offset inside `fe 1e 02 00` (offset 5) fails closed
  const rPropBad = runCli([
    "offset",
    "propose",
    "--file",
    validPath,
    "--at",
    "5",
    "--expected",
    "1e",
    "--new",
    "25",
    "--target",
    "wasm32-threads",
    "--json",
  ]);
  assert.equal(rPropBad.status, 1);
  assert.equal((JSON.parse(rPropBad.stdout) as { code: string }).code, "unaligned-offset");
});

test("hex-index index, search, slice, and scoped lint/lint-offsets/validate-wasm support wasm32/wasm64 threads", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr3-idx-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const mod32 = buildWasmThreadsCorpusModule(false);
  const mod64 = buildWasmThreadsCorpusModule(true);
  const wasm32Path = join(dir, "threads32.wasm");
  const wasm64Path = join(dir, "threads64.wasm");
  const hex32Path = join(dir, "threads32.hex");
  writeFileSync(wasm32Path, Buffer.from(mod32));
  writeFileSync(wasm64Path, Buffer.from(mod64));
  writeFileSync(hex32Path, toHexLines(mod32), "utf8");

  // 1. hex-index index on full threads module .hex
  const rIdx = runCli(["--experimental=hex-index", "index", "--file", hex32Path, "--target", "wasm32-core-threads"]);
  assert.equal(rIdx.status, 0, rIdx.stdout + rIdx.stderr);
  const idxJson = JSON.parse(rIdx.stdout) as { ok: boolean; target: string; routines: { name: string }[] };
  assert.equal(idxJson.ok, true);
  assert.equal(idxJson.target, "wasm32-threads");
  assert.ok(idxJson.routines.some((r) => r.name === "atomics67"), rIdx.stdout);

  // 2. hex-index search finds atomic opClass, memory reads, and memory writes
  const rSearchAtomic = runCli([
    "--experimental=hex-index",
    "search",
    "--file",
    hex32Path,
    "--target",
    "wasm32-threads",
    "--op",
    "atomic",
    "--limit",
    "200",
  ]);
  assert.equal(rSearchAtomic.status, 0, rSearchAtomic.stdout + rSearchAtomic.stderr);
  const searchJson = JSON.parse(rSearchAtomic.stdout) as { ok: boolean; matches: { mnemonic: string }[] };
  assert.equal(searchJson.ok, true);
  const distinctAtomic = new Set(searchJson.matches.map((m) => m.mnemonic));
  assert.equal(distinctAtomic.size, 67, "expected all 67 distinct 0xfe opcodes in corpus module");

  const rSearchWrite = runCli([
    "--experimental=hex-index",
    "search",
    "--file",
    hex32Path,
    "--target",
    "wasm32-threads",
    "--op",
    "atomic",
    "--writes-mem",
    "--limit",
    "200",
  ]);
  assert.equal(rSearchWrite.status, 0, rSearchWrite.stdout + rSearchWrite.stderr);
  const writeMnems = (JSON.parse(rSearchWrite.stdout) as { matches: { mnemonic: string }[] }).matches.map((m) => m.mnemonic);
  assert.ok(writeMnems.includes("i32.atomic.rmw.add"), "atomic RMW should classify as mem write");
  assert.ok(writeMnems.includes("i64.atomic.rmw.cmpxchg"), "atomic cmpxchg should classify as mem write");

  // 3. hex-index slice on threads module
  const rSlice = runCli([
    "--experimental=hex-index",
    "slice",
    "--file",
    hex32Path,
    "--target",
    "wasm32-threads",
    "--routine",
    "atomics67",
  ]);
  assert.equal(rSlice.status, 0, rSlice.stdout + rSlice.stderr);

  // 4. Scoped lint, lint-offsets, and validate-wasm (.hex and .wasm, 32-bit and 64-bit)
  const rScLint = runCli([
    "--experimental=hex-index",
    "lint",
    "--scope",
    "atomics67",
    "--file",
    hex32Path,
    "--target",
    "wasm32-core-threads",
  ]);
  assert.equal(rScLint.status, 0, rScLint.stdout + rScLint.stderr);

  const rScOff = runCli([
    "--experimental=hex-index",
    "lint-offsets",
    "--scope",
    "atomics67",
    "--file",
    hex32Path,
    "--target",
    "wasm32-core-threads",
  ]);
  assert.equal(rScOff.status, 0, rScOff.stdout + rScOff.stderr);

  const rScVal32 = runCli([
    "--experimental=hex-index",
    "validate-wasm",
    "--scope",
    "atomics67",
    "--wasm",
    wasm32Path,
    "--target",
    "wasm32-core-threads",
  ]);
  assert.equal(rScVal32.status, 0, rScVal32.stdout + rScVal32.stderr);

  const rScVal64 = runCli([
    "--experimental=hex-index",
    "validate-wasm",
    "--scope",
    "atomics67",
    "--wasm",
    wasm64Path,
    "--target",
    "wasm64-core-threads",
  ]);
  assert.equal(rScVal64.status, 0, rScVal64.stdout + rScVal64.stderr);

  // 5. Negative: scoped verify-wasm-leaf remains strictly refused fail-closed
  const rScVerify = runCli([
    "--experimental=hex-index",
    "verify-wasm-leaf",
    "--scope",
    "atomics67",
    "--wasm",
    wasm32Path,
    "--target",
    "wasm32-core-threads",
  ]);
  assert.equal(rScVerify.status, 1);
  assert.equal((JSON.parse(rScVerify.stdout) as { code: string }).code, "target-not-implemented");
});
