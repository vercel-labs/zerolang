/**
 * PR 3 tests for WebAssembly Memory64 (`wasm64`) hex lab tools:
 *   1. `zero fmt --target wasm64-*` on standalone >4 GiB memarg hex and full Memory64 modules
 *      (positive idempotency + byte preservation; negative fail-closed on wasm32-* and bad opcodes).
 *   2. `zero lint-offsets --target wasm64-*` and `zero lint --target wasm64-*` (rulers, structured
 *      branch labels/depths across 64-bit memarg offsets, comment-disagreement, non-minimal LEB128).
 *   3. `zero offset propose --target wasm64-*` (replacing/inserting around 64-bit memarg offsets,
 *      mid-memarg unaligned-offset refusal, control-depth-mismatch, wasm32-* refusal).
 *   4. `zero --experimental=hex-index` (`index`, `search`, `slice`, scoped `lint`, scoped
 *      `lint-offsets`, scoped `validate-wasm`) on Memory64 `.hex` and `.wasm`, while keeping
 *      scoped `verify-wasm-leaf` fail-closed (`target-not-implemented`) until PR 4.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildWasm64CorpusModule } from "../scripts/wasm-third-decoder/corpus.ts";
import { resolveHexIndexTarget } from "../src/experimental/hex-index/parse.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  checkWasmOffsets,
  formatWasmSource,
  lintWasmSource,
  proposeWasmOffsets,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm64-pr3-"));
}

function json(res: { stdout: string }): Record<string, unknown> {
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

function bytesToHexFile(bytes: readonly number[], perLine: number = 8): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += perLine) {
    const chunk = bytes
      .slice(i, i + perLine)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    lines.push(i.toString(16).padStart(4, "0") + ": " + chunk);
  }
  return lines.join("\n") + "\n";
}

// Standalone wasm64 instruction stream with a >4 GiB 64-bit memarg offset (2^32 = 80 80 80 80 10)
// inside a structured block/loop with $exit / $L labels.
const STANDALONE_WASM64_LOOP = [
  "0000: 02 40                ; block $exit",
  "0002: 03 40                ; loop $L",
  "0004: 20 00                ; local.get 0",
  "0006: 29 00 80 80 80 80 10 ; i64.load offset=4294967296",
  "000d: 50                   ; i64.eqz",
  "000e: 0d 01                ; br_if $exit",
  "0010: 0c 00                ; br $L",
  "0012: 0b                   ; end",
  "0013: 0b                   ; end",
  "0014: 0f                   ; return",
  "",
].join("\n");

test("zero fmt --target wasm64-* canonicalizes 64-bit memarg and Memory64 module hex and fails closed under wasm32-*", () => {
  const dir = fresh();

  // Messy standalone wasm64 hex with a 6-byte u64 memarg offset (2^32).
  const messy = [
    "0000: 20   00 ; local.get 0",
    "0099: 29 00 80 80 80 80 10   ; i64.load offset=2^32",
    "0001: 0F ; return",
    "",
  ].join("\n");
  const file = join(dir, "messy64.hex");
  writeFileSync(file, messy, "utf8");

  // Negative: wasm32-core refuses the >4 GiB memarg offset without touching the file.
  const w32 = runCli(["fmt", "--target", "wasm32-core", "--file", file]);
  assert.equal(w32.status, 1);
  assert.equal(json(w32).code, "leb128-overflow");
  assert.equal(readFileSync(file, "utf8"), messy);

  // --check under wasm64-core reports not-formatted and preserves original text.
  const chk1 = runCli(["fmt", "--target", "wasm64-core", "--file", file, "--check"]);
  assert.equal(chk1.status, 1, chk1.stdout + chk1.stderr);
  assert.equal(json(chk1).code, "not-formatted");
  assert.equal(readFileSync(file, "utf8"), messy);

  // Format in-place under wasm64-core -> canonical rulers, lowercase hex, idempotent on --check.
  const fmtOk = runCli(["fmt", "--target", "wasm64-core", "--file", file]);
  assert.equal(fmtOk.status, 0, fmtOk.stdout + fmtOk.stderr);
  const after = readFileSync(file, "utf8");
  assert.match(after, /^0000: 20 00/m);
  assert.match(after, /^0002: 29 00 80 80 80 80 10/m);
  assert.match(after, /^0009: 0f/m);

  const chk2 = runCli(["fmt", "--target", "wasm64-browser", "--file", file, "--check"]);
  assert.equal(chk2.status, 0, chk2.stdout + chk2.stderr);
  assert.equal(json(chk2).changed, false);

  // Full Memory64 binary module `.hex` formats cleanly under wasm64-browser and fails under wasm32-core.
  const m64Hex = bytesToHexFile(buildWasm64CorpusModule());
  const modFile = join(dir, "mod64.hex");
  writeFileSync(modFile, m64Hex, "utf8");

  const modOk = runCli(["fmt", "--target", "wasm64-browser", "--file", modFile, "--check"]);
  assert.equal(modOk.status, 0, modOk.stdout + modOk.stderr);

  const modW32 = runCli(["fmt", "--target", "wasm32-core", "--file", modFile, "--check"]);
  assert.equal(modW32.status, 1);
  assert.equal(json(modW32).code, "wasm-invalid-limits");

  // Direct API parity check + negative invalid opcode under wasm64.
  const parsed = parseHexWithMap(m64Hex, "mod64.hex");
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(formatWasmSource(parsed.map, m64Hex, true, undefined, true).ok, true);
    assert.equal(formatWasmSource(parsed.map, m64Hex, true, undefined, false).ok, false);
  }
  const badFile = join(dir, "bad64.hex");
  writeFileSync(badFile, "0000: fe 00 ; invalid\n", "utf8");
  assert.equal(runCli(["fmt", "--target", "wasm64-core", "--file", badFile]).status, 1);
});

test("zero lint-offsets and lint --target wasm64-* verify 64-bit memarg rulers, branch labels, and comment disagreements", () => {
  const dir = fresh();
  const okFile = join(dir, "loop64.hex");
  writeFileSync(okFile, STANDALONE_WASM64_LOOP, "utf8");

  // Positive: lint-offsets and lint succeed with 2 branches and 2 checked targets.
  const loOk = runCli(["lint-offsets", "--target", "wasm64-core", "--file", okFile]);
  assert.equal(loOk.status, 0, loOk.stdout + loOk.stderr);
  const loBody = json(loOk);
  assert.equal(loBody.code, "offsets-match");
  assert.equal(loBody.branches, 2);
  assert.equal(loBody.targets_checked, 2);

  const lintOk = runCli(["lint", "--target", "wasm64-core", "--file", okFile]);
  assert.equal(lintOk.status, 0, lintOk.stdout + lintOk.stderr);
  assert.equal(json(lintOk).ok, true);

  // Positive: full Memory64 module `.hex` passes lint under wasm64-browser and fails under wasm32-core.
  const modFile = join(dir, "mod64.hex");
  writeFileSync(modFile, bytesToHexFile(buildWasm64CorpusModule()), "utf8");
  assert.equal(runCli(["lint", "--target", "wasm64-browser", "--file", modFile]).status, 0);
  const modLintW32 = runCli(["lint", "--target", "wasm32-core", "--file", modFile]);
  assert.equal(modLintW32.status, 1);
  assert.equal(json(modLintW32).code, "wasm-invalid-limits");

  // Negative 1: wrong branch depth after a 6-byte memarg offset.
  const badBranch = join(dir, "bad-branch64.hex");
  writeFileSync(
    badBranch,
    STANDALONE_WASM64_LOOP.replace("000e: 0d 01                ; br_if $exit", "000e: 0d 00                ; br_if $exit"),
    "utf8",
  );
  const bbRes = runCli(["lint-offsets", "--target", "wasm64-core", "--file", badBranch]);
  assert.equal(bbRes.status, 1);
  assert.equal(json(bbRes).code, "branch-target-mismatch");

  // Negative 2: comment mnemonic disagreement on a 64-bit memarg load (`i32.load` vs `i64.load`).
  const badComment = join(dir, "bad-comment64.hex");
  writeFileSync(
    badComment,
    STANDALONE_WASM64_LOOP.replace("; i64.load offset=4294967296", "; i32.load offset=4294967296"),
    "utf8",
  );
  const bcRes = runCli(["lint", "--target", "wasm64-core", "--file", badComment]);
  assert.equal(bcRes.status, 1);
  const bcBody = json(bcRes);
  assert.equal(bcBody.code, "comment-disagreement");

  // Direct API checks: memory64=true vs memory64=false.
  const parsed = parseHexWithMap(STANDALONE_WASM64_LOOP, "loop64.hex");
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(checkWasmOffsets(parsed.map, null, true, true).branches, 2);
    assert.equal(lintWasmSource(parsed.map, null, true, true).ok, true);
    assert.equal(lintWasmSource(parsed.map, null, true, false).ok, false);
  }
});

test("zero offset propose --target wasm64-* shifts across 64-bit memarg offsets and rejects unaligned or wasm32-* 64-bit spans", () => {
  const dir = fresh();
  const file = join(dir, "loop64.hex");
  writeFileSync(file, STANDALONE_WASM64_LOOP, "utf8");

  // Positive 1: insert a nop before the 7-byte i64.load (at offset 4, replacing `20 00` with `01 20 00`).
  const propJson = runCli([
    "offset", "propose",
    "--target", "wasm64-core",
    "--file", file,
    "--at", "4",
    "--expected", "20 00",
    "--new", "01 20 00",
    "--json",
  ]);
  assert.equal(propJson.status, 0, propJson.stdout + propJson.stderr);
  const body = json(propJson);
  assert.equal(body.ok, true);
  assert.equal(body.code, "proposed");
  assert.equal(body.delta, 1);
  const shifted = body.shifted_instructions as { old_offset: number; new_offset: number; mnemonic: string }[];
  assert.equal(shifted[0]?.old_offset, 6);
  assert.equal(shifted[0]?.new_offset, 7);
  assert.equal(shifted[0]?.mnemonic, "i64.load");

  // Plain-text output names wasm64 structured branches.
  const propText = runCli([
    "offset", "propose",
    "--target", "wasm64-browser",
    "--file", file,
    "--at", "4",
    "--expected", "20 00",
    "--new", "01 20 00",
  ]);
  assert.equal(propText.status, 0, propText.stdout + propText.stderr);
  assert.match(propText.stdout, /wasm64 structured branches/);

  // Positive 2: widen a 3-byte `i64.load offset=0` to a 7-byte `i64.load offset=2^32` via direct API.
  const apiOk = proposeWasmOffsets(
    [0x20, 0x00, 0x29, 0x00, 0x00, 0x0f],
    2,
    [0x29, 0x00, 0x00],
    [0x29, 0x00, 0x80, 0x80, 0x80, 0x80, 0x10],
    "wasm64-core",
  );
  assert.equal(apiOk.ok, true);
  if (apiOk.ok) {
    assert.equal(apiOk.delta, 4);
    assert.equal(apiOk.shifted_instructions[0]?.old_offset, 5);
    assert.equal(apiOk.shifted_instructions[0]?.new_offset, 9);
  }

  // Negative 1: unaligned `--at 8` falling inside the 6-byte memarg.offset fails with unaligned-offset.
  const unaligned = runCli([
    "offset", "propose",
    "--target", "wasm64-core",
    "--file", file,
    "--at", "8",
    "--expected", "80",
    "--new", "80",
    "--json",
  ]);
  assert.equal(unaligned.status, 1);
  assert.equal(json(unaligned).code, "unaligned-offset");

  // Negative 2: unbalanced block depth rejected.
  const badDepth = proposeWasmOffsets([0x20, 0x00, 0x0f], 0, [0x20, 0x00], [0x02, 0x40], "wasm64-core");
  assert.equal(badDepth.ok, false);
  if (!badDepth.ok) assert.equal(badDepth.code, "control-depth-mismatch");

  // Negative 3: exact same >4 GiB memarg file fails closed under --target wasm32-core.
  const w32Refused = runCli([
    "offset", "propose",
    "--target", "wasm32-core",
    "--file", file,
    "--at", "4",
    "--expected", "20 00",
    "--new", "01 20 00",
    "--json",
  ]);
  assert.equal(w32Refused.status, 1);
  assert.equal(json(w32Refused).code, "leb128-overflow");
});

test("hex-index supports wasm64 index, search, slice, and scoped lint/lint-offsets/validate-wasm while keeping verify-wasm-leaf gated", () => {
  assert.equal(resolveHexIndexTarget("wasm64"), "wasm64");
  assert.equal(resolveHexIndexTarget("wasm64-core"), "wasm64");
  assert.equal(resolveHexIndexTarget("wasm64-browser"), "wasm64");

  const dir = fresh();
  const m64Bytes = buildWasm64CorpusModule();
  const wasmPath = join(dir, "m64.wasm");
  writeFileSync(wasmPath, Buffer.from(m64Bytes));
  const modHexPath = join(dir, "m64.hex");
  writeFileSync(modHexPath, bytesToHexFile(m64Bytes), "utf8");
  const loopHexPath = join(dir, "loop64.hex");
  writeFileSync(loopHexPath, STANDALONE_WASM64_LOOP, "utf8");

  // 1. index on Memory64 module .hex discovers exported routines and reports target="wasm64".
  const idx = runCli(["--experimental=hex-index", "index", "--target", "wasm64-browser", "--file", modHexPath]);
  assert.equal(idx.status, 0, idx.stdout + idx.stderr);
  const idxBody = json(idx);
  assert.equal(idxBody.ok, true);
  assert.equal(idxBody.target, "wasm64");
  const routines = idxBody.routines as { name: string; memory: { reads: boolean; writes: boolean } }[];
  assert.equal(routines.some((r) => r.name === "load64" && r.memory.reads), true);

  // Negative: index with --target wasm32-core refuses the Memory64 module fail-closed.
  const idxW32 = runCli(["--experimental=hex-index", "index", "--target", "wasm32-core", "--file", modHexPath]);
  assert.equal(idxW32.status, 1);
  assert.equal(json(idxW32).code, "wasm-invalid-limits");

  // 2. search finds `i64.load` and memory reads on standalone wasm64 hex with >4 GiB memarg.
  const srch = runCli([
    "--experimental=hex-index",
    "search",
    "--target", "wasm64-core",
    "--file", loopHexPath,
    "--mnemonic", "i64.load",
    "--reads-mem",
  ]);
  assert.equal(srch.status, 0, srch.stdout + srch.stderr);
  const srchBody = json(srch);
  assert.equal(srchBody.target, "wasm64");
  assert.equal((srchBody.matches as unknown[]).length, 1);

  // 3. slice extracts routine `load64` with disassembly from the Memory64 module .hex.
  const slc = runCli([
    "--experimental=hex-index",
    "slice",
    "--target", "wasm64-browser",
    "--file", modHexPath,
    "--routine", "load64",
    "--with-disasm",
  ]);
  assert.equal(slc.status, 0, slc.stdout + slc.stderr);
  const slcBody = json(slc);
  assert.equal(slcBody.ok, true);
  assert.equal(slcBody.target, "wasm64");
  assert.equal((slcBody.lines as unknown[]).length >= 1, true);

  // 4. Scoped lint & lint-offsets work on wasm64.
  const sLint = runCli([
    "--experimental=hex-index",
    "lint",
    "--scope", "lines:1-6",
    "--target", "wasm64-core",
    "--file", loopHexPath,
  ]);
  assert.equal(sLint.status, 0, sLint.stdout + sLint.stderr);
  assert.equal(json(sLint).ok, true);

  const sOff = runCli([
    "--experimental=hex-index",
    "lint-offsets",
    "--scope", "lines:1-6",
    "--target", "wasm64-core",
    "--file", loopHexPath,
  ]);
  assert.equal(sOff.status, 0, sOff.stdout + sOff.stderr);
  assert.equal(json(sOff).ok, true);

  // 5. Scoped validate-wasm succeeds with --target wasm64-browser (binary .wasm by routine name AND .hex)
  //    and STILL fails closed when unprofiled (no --target / --profile).
  const sValBin = runCli([
    "--experimental=hex-index",
    "validate-wasm",
    "--scope", "load64",
    "--target", "wasm64-browser",
    "--wasm", wasmPath,
  ]);
  assert.equal(sValBin.status, 0, sValBin.stdout + sValBin.stderr);
  assert.equal(json(sValBin).ok, true);

  const sValHex = runCli([
    "--experimental=hex-index",
    "validate-wasm",
    "--scope", "load64",
    "--target", "wasm64-browser",
    "--file", modHexPath,
  ]);
  assert.equal(sValHex.status, 0, sValHex.stdout + sValHex.stderr);
  assert.equal(json(sValHex).ok, true);

  const sValUnprofiled = runCli([
    "--experimental=hex-index",
    "validate-wasm",
    "--scope", "0x0..0x8",
    "--wasm", wasmPath,
  ]);
  assert.equal(sValUnprofiled.status, 1);
  assert.equal(json(sValUnprofiled).code, "wasm-invalid-limits");

  // 6. Scoped verify-wasm-leaf on wasm64 now runs the 64-bit static verifier (PR 4),
  //    refusing `m64.wasm`'s >4 GiB memarg offset as memory-out-of-bounds (not target-not-implemented).
  const sVerify = runCli([
    "--experimental=hex-index",
    "verify-wasm-leaf",
    "--scope", "0x0..0x4",
    "--target", "wasm64-browser",
    "--wasm", wasmPath,
  ]);
  assert.equal(sVerify.status, 1);
  assert.equal(json(sVerify).code, "memory-out-of-bounds");
});
