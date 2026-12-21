/**
 * Tests for `fmt`, `lint`, `lint-offsets`, and `offset propose` on WebAssembly (`wasm32`)
 * hex sources (`src/wasm/hex-tools.ts`). Runs under both Node and `ZERO_BIN=dist/zero`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  WASM_TEMPLATES,
  checkWasmOffsets,
  formatWasmSource,
  lintWasmSource,
  materializeWasmTemplate,
  proposeWasmOffsets,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-hex-"));
}

test("zero fmt --target wasm32-* canonicalizes wasm hex, preserves exact bytes, and refuses invalid bytes", () => {
  const dir = fresh();
  const messy = [
    "0000: 20   00 ; local.get 0",
    "0099: 20 01    ; local.get 1",
    "0001: 6A  ; i32.add",
    "0002: 0F ; return",
    "",
  ].join("\n");
  const file = join(dir, "messy.hex");
  writeFileSync(file, messy);

  // --check reports not-formatted (exit 1) and does not modify the file.
  const checkBefore = runCli(["fmt", "--target", "wasm32-core", "--file", file, "--check"]);
  assert.equal(checkBefore.status, 1, checkBefore.stdout + checkBefore.stderr);
  assert.equal((JSON.parse(checkBefore.stdout) as { code: string }).code, "not-formatted");
  assert.equal(readFileSync(file, "utf8"), messy);

  // Formatting writes canonical rulers, lowercase pairs, and aligned comments.
  const formatted = runCli(["fmt", "--target", "wasm32-core", "--file", file]);
  assert.equal(formatted.status, 0, formatted.stdout + formatted.stderr);
  const after = readFileSync(file, "utf8");
  assert.match(after, /^0000: 20 00/m);
  assert.match(after, /^0002: 20 01/m);
  assert.match(after, /^0004: 6a/m);
  assert.match(after, /^0005: 0f/m);

  // Second pass with --check is clean (idempotent).
  const checkAfter = runCli(["fmt", "--target", "wasm32-core", "--file", file, "--check"]);
  assert.equal(checkAfter.status, 0, checkAfter.stdout + checkAfter.stderr);
  assert.equal((JSON.parse(checkAfter.stdout) as { changed: boolean }).changed, false);

  // Invalid wasm opcode (0xfe) fails closed without writing.
  const badFile = join(dir, "bad.hex");
  const badText = "0000: fe 00 ; invalid\n";
  writeFileSync(badFile, badText);
  const badRes = runCli(["fmt", "--target", "wasm32-core", "--file", badFile]);
  assert.equal(badRes.status, 1);
  assert.equal(readFileSync(badFile, "utf8"), badText);

  // Full `.wasm` binary module hex (from materialized template) formats cleanly too.
  const mat = materializeWasmTemplate(WASM_TEMPLATES[0]!);
  assert.equal(mat.ok, true);
  if (mat.ok) {
    const modLines: string[] = [];
    for (let i = 0; i < mat.bytes.length; i += 8) {
      const slice = mat.bytes.slice(i, i + 8).map((b) => b.toString(16).padStart(2, "0")).join(" ");
      modLines.push(i.toString(16).padStart(4, "0") + ": " + slice);
    }
    const modHex = modLines.join("\n") + "\n";
    const parsed = parseHexWithMap(modHex, "mod.hex");
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      const res = formatWasmSource(parsed.map, modHex);
      assert.equal(res.ok, true);
    }
  }
});

test("zero lint-offsets --target wasm32-* checks rulers, duplicate labels, and structured branch depths/labels", () => {
  const dir = fresh();

  // Positive fixture: test/fixtures/wasm/sum-loop.hex is clean.
  const okCli = runCli(["lint-offsets", "--target", "wasm32-core", "--file", "test/fixtures/wasm/sum-loop.hex"]);
  assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  const okBody = JSON.parse(okCli.stdout) as { ok: boolean; code: string; branches: number; targets_checked: number };
  assert.equal(okBody.ok, true);
  assert.equal(okBody.code, "offsets-match");
  assert.equal(okBody.branches, 2);
  assert.equal(okBody.targets_checked, 2);

  // Negative 1: wrong ruler offset.
  const badRuler = join(dir, "bad-ruler.hex");
  writeFileSync(badRuler, "0000: 20 00 ; local.get 0\n0005: 0f    ; return\n");
  const r1 = runCli(["lint-offsets", "--target", "wasm32-core", "--file", badRuler]);
  assert.equal(r1.status, 1);
  assert.equal((JSON.parse(r1.stdout) as { code: string }).code, "ruler-mismatch");

  // Negative 2: br_if comments `$exit` (depth 1) but encodes depth 0 (`0d 00`).
  const wrongDepth = join(dir, "wrong-depth.hex");
  writeFileSync(
    wrongDepth,
    [
      "0000: 02 40 ; block $exit",
      "0002: 03 40 ; loop $L",
      "0004: 20 00 ; local.get 0",
      "0006: 0d 00 ; br_if $exit",
      "0008: 0b    ; end",
      "0009: 0b    ; end",
      "",
    ].join("\n"),
  );
  const r2 = runCli(["lint-offsets", "--target", "wasm32-core", "--file", wrongDepth]);
  assert.equal(r2.status, 1);
  assert.equal((JSON.parse(r2.stdout) as { code: string }).code, "branch-target-mismatch");

  // Negative 3: br comment names unknown enclosing label `$missing`.
  const unknownLabel = join(dir, "unknown-label.hex");
  writeFileSync(
    unknownLabel,
    [
      "0000: 02 40 ; block $exit",
      "0002: 0c 00 ; br $missing",
      "0004: 0b    ; end",
      "",
    ].join("\n"),
  );
  const r3 = runCli(["lint-offsets", "--target", "wasm32-core", "--file", unknownLabel]);
  assert.equal(r3.status, 1);
  assert.equal((JSON.parse(r3.stdout) as { code: string }).code, "label-unknown");

  // Negative 4: br encodes depth 5 exceeding control stack depth.
  const deepBr = parseHexWithMap("0000: 0c 05 ; br 5\n", "deep.hex");
  assert.equal(deepBr.ok, true);
  if (deepBr.ok) {
    const chk = checkWasmOffsets(deepBr.map);
    assert.equal(chk.problems[0]?.code, "branch-target-mismatch");
  }

  // Positive: two blocks sharing a single line only assign the line's label to the first block,
  // so `br 1 ; br $outer` resolves to the outer block (depth 1) without collision.
  const multiBlockLine = parseHexWithMap(
    [
      "0000: 02 40 03 40 ; block $outer",
      "0004: 0c 01       ; br $outer",
      "0006: 0b          ; end",
      "0007: 0b          ; end",
      "",
    ].join("\n"),
    "multi-block.hex",
  );
  assert.equal(multiBlockLine.ok, true);
  if (multiBlockLine.ok) {
    const chk = checkWasmOffsets(multiBlockLine.map);
    assert.equal(chk.problems.length, 0);
  }
});

test("zero lint --target wasm32-* detects comment mnemonic/immediate disagreements and reports non-minimal LEB128 advisories", () => {
  const dir = fresh();

  // Positive: sum-loop.hex is lint-clean.
  const okCli = runCli(["lint", "--target", "wasm32-core", "--file", "test/fixtures/wasm/sum-loop.hex"]);
  assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  const okBody = JSON.parse(okCli.stdout) as { ok: boolean; code: string; problems: unknown[] };
  assert.equal(okBody.ok, true);
  assert.equal(okBody.code, "lint-clean");
  assert.equal(okBody.problems.length, 0);

  // Negative 1: comment says `i32.sub` while bytes decode as `i32.add` (0x6a).
  const badMnem = join(dir, "bad-mnem.hex");
  writeFileSync(badMnem, "0000: 20 00 ; local.get 0\n0002: 20 01 ; local.get 1\n0004: 6a    ; i32.sub\n0005: 0f    ; return\n");
  const r1 = runCli(["lint", "--target", "wasm32-core", "--file", badMnem]);
  assert.equal(r1.status, 1);
  assert.equal((JSON.parse(r1.stdout) as { code: string }).code, "comment-disagreement");

  // Negative 2: comment says `local.get 2` while bytes encode `local.get 1`.
  const badImm = join(dir, "bad-imm.hex");
  writeFileSync(badImm, "0000: 20 01 ; local.get 2\n0002: 0f    ; return\n");
  const r2 = runCli(["lint", "--target", "wasm32-core", "--file", badImm]);
  assert.equal(r2.status, 1);
  assert.equal((JSON.parse(r2.stdout) as { code: string }).code, "comment-disagreement");

  // Advisory (exit 0): non-minimal LEB128 immediate `20 81 00` for `local.get 1`.
  const nonMin = join(dir, "non-min.hex");
  writeFileSync(nonMin, "0000: 20 81 00 ; local.get 1\n0003: 0f       ; return\n");
  const r3 = runCli(["lint", "--target", "wasm32-core", "--file", nonMin]);
  assert.equal(r3.status, 0, r3.stdout + r3.stderr);
  const body3 = JSON.parse(r3.stdout) as { ok: boolean; advisories: { code: string }[] };
  assert.equal(body3.ok, true);
  assert.equal(body3.advisories[0]?.code, "long-encoding");

  // Direct API SIMD instruction lint (v128.const + i8x16.extract_lane_u lane mismatch).
  const simdBad = parseHexWithMap("0000: fd 16 03 ; i8x16.extract_lane_u 5\n", "simd.hex");
  assert.equal(simdBad.ok, true);
  if (simdBad.ok) {
    const out = lintWasmSource(simdBad.map);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.equal(out.report.problems[0]?.code, "comment-disagreement");
    }
  }
});

test("zero offset propose --target wasm32-* validates instruction alignment, control balance, and shifts offsets read-only", () => {
  // Valid length-changing insertion inside test/fixtures/wasm/sum-loop.hex (at offset 13, replace `41 01` with `41 01 01`).
  const okCli = runCli([
    "offset", "propose",
    "--target", "wasm32-core",
    "--file", "test/fixtures/wasm/sum-loop.hex",
    "--at", "13",
    "--expected", "41 01",
    "--new", "41 01 01",
    "--json",
  ]);
  assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  const okBody = JSON.parse(okCli.stdout) as {
    ok: boolean;
    code: string;
    delta: number;
    relocations: unknown[];
    shifted_instructions: { old_offset: number; new_offset: number }[];
  };
  assert.equal(okBody.ok, true);
  assert.equal(okBody.code, "proposed");
  assert.equal(okBody.delta, 1);
  assert.equal(okBody.relocations.length, 0);
  assert.ok(okBody.shifted_instructions.length > 0);
  assert.equal(okBody.shifted_instructions[0]?.new_offset, (okBody.shifted_instructions[0]?.old_offset ?? 0) + 1);

  // Refuses offset inside an instruction (offset 14 is inside `41 01` at 13..15).
  const unaligned = runCli([
    "offset", "propose",
    "--target", "wasm32-core",
    "--file", "test/fixtures/wasm/sum-loop.hex",
    "--at", "14",
    "--expected", "01",
    "--new", "02",
    "--json",
  ]);
  assert.equal(unaligned.status, 1);
  assert.equal((JSON.parse(unaligned.stdout) as { code: string }).code, "unaligned-offset");

  // Refuses replacement that breaks structured control nesting depth (`41 01` -> `02 40` opens an unclosed block).
  const badDepth = proposeWasmOffsets([0x41, 0x01, 0x0f], 0, [0x41, 0x01], [0x02, 0x40], "wasm32-core");
  assert.equal(badDepth.ok, false);
  if (!badDepth.ok) {
    assert.equal(badDepth.code, "control-depth-mismatch");
  }

  // Refuses net-zero replacement that closes the outer function early (`01` -> `0b 02 40` in `01 0b`).
  const earlyClose = proposeWasmOffsets([0x01, 0x0b], 0, [0x01], [0x0b, 0x02, 0x40], "wasm32-core");
  assert.equal(earlyClose.ok, false);
  if (!earlyClose.ok) {
    assert.equal(earlyClose.code, "control-depth-mismatch");
  }

  // Security DoS regression 1: one wide packed line must not pad every short annotated line
  // to thousands of spaces, and oversized formatted output is rejected before string allocation.
  const packedLine = "0000: " + "01 ".repeat(1000).trim() + " ; packed nops";
  const shortLines: string[] = [packedLine];
  for (let i = 0; i < 500; i++) {
    shortLines.push((1000 + i).toString(16).padStart(4, "0") + ": 01 ; nop");
  }
  const wideText = shortLines.join("\n") + "\n";
  const wideParsed = parseHexWithMap(wideText, "wide.hex");
  assert.equal(wideParsed.ok, true);
  if (wideParsed.ok) {
    const wideFmt = formatWasmSource(wideParsed.map, wideText);
    assert.equal(wideFmt.ok, true);
    if (wideFmt.ok) {
      // Without column capping this would exceed 1.5 MB; capped it stays compact (< 80 KB).
      assert.ok(wideFmt.text.length < 100_000, `bounded fmt output (got ${String(wideFmt.text.length)} chars)`);
    }
    // Enforcing a smaller output cap fails closed with format-output-too-large.
    const tooLarge = formatWasmSource(wideParsed.map, wideText, true, 4096);
    assert.equal(tooLarge.ok, false);
    if (!tooLarge.ok) {
      assert.equal(tooLarge.code, "format-output-too-large");
    }
  }

  // Security DoS regression 2: linear-time advancing cursor + binary search handles 10,000 lines quickly.
  const bigLines: string[] = [];
  for (let i = 0; i < 10_000; i++) {
    bigLines.push(i.toString(16).padStart(4, "0") + ": 01 ; nop");
  }
  const bigParsed = parseHexWithMap(bigLines.join("\n") + "\n", "big.hex");
  assert.equal(bigParsed.ok, true);
  if (bigParsed.ok) {
    const t0 = Date.now();
    const offRes = checkWasmOffsets(bigParsed.map);
    const lintRes = lintWasmSource(bigParsed.map);
    const elapsed = Date.now() - t0;
    assert.equal(offRes.problems.length, 0);
    assert.equal(lintRes.ok, true);
    assert.ok(elapsed < 5000, `O(N) lint completed quickly (${String(elapsed)} ms)`);
  }

  // Review regression 1: two branches sharing one source line must not check the first branch's
  // target comment against the second branch.
  const sharedBranchLine = parseHexWithMap(
    [
      "0000: 02 40 ; block $outer",
      "0002: 03 40 ; loop $inner",
      "0004: 41 01 ; i32.const 1",
      "0006: 0d 00 0c 01 ; br_if $inner",
      "000a: 0b ; end",
      "000b: 0b ; end",
    ].join("\n") + "\n",
    "shared-branch.hex",
  );
  assert.equal(sharedBranchLine.ok, true);
  if (sharedBranchLine.ok) {
    const offRes = checkWasmOffsets(sharedBranchLine.map);
    assert.equal(offRes.problems.length, 0, JSON.stringify(offRes.problems));
    const lintRes = lintWasmSource(sharedBranchLine.map);
    assert.equal(lintRes.ok, true);
    if (lintRes.ok) {
      assert.equal(lintRes.report.problems.length, 0, JSON.stringify(lintRes.report.problems));
    }
  }

  // Review regression 2: replacing `01` (nop) with `05` (else) inside valid body `01 0b`
  // must be refused because the resulting `else` has no matching `if`.
  const elseProp = proposeWasmOffsets([0x01, 0x0b], 0, [0x01], [0x05], "else-test.hex");
  assert.equal(elseProp.ok, false);
  if (elseProp.ok === false) {
    assert.equal(elseProp.code, "control-depth-mismatch");
  }

  // Security DoS regression 3: O(1) shadowing-aware label stack handles deeply nested blocks
  // with many labeled branches without quadratic stack scans, and preserves label shadowing on end.
  const shadowLines: string[] = [];
  let sOff = 0;
  shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 02 40 ; block $outer`); sOff += 2;
  for (let d = 0; d < 2000; d++) {
    shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 02 40 ; block $b${String(d)}`);
    sOff += 2;
  }
  // Inner shadowed $outer block: br 0 targets inner $outer, then after its end, br 2000 targets outer $outer.
  shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 02 40 ; block $outer`); sOff += 2;
  shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 0c 00 ; br $outer`); sOff += 2;
  shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 0b ; end`); sOff += 1;
  // 2000 in uleb128 = d0 0f
  for (let b = 0; b < 500; b++) {
    shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 0c d0 0f ; br $outer`);
    sOff += 3;
  }
  for (let d = 0; d < 2001; d++) {
    shadowLines.push(`${sOff.toString(16).padStart(4, "0")}: 0b ; end`);
    sOff += 1;
  }
  const shadowParsed = parseHexWithMap(shadowLines.join("\n") + "\n", "shadow.hex");
  assert.equal(shadowParsed.ok, true);
  if (shadowParsed.ok) {
    const t0 = performance.now();
    const offShadow = checkWasmOffsets(shadowParsed.map);
    const dt = performance.now() - t0;
    assert.equal(offShadow.problems.length, 0, JSON.stringify(offShadow.problems));
    assert.ok(dt < 2000, `shadowed nested label lookup stays O(1), took ${dt.toFixed(1)} ms`);
  }

  // Unknown target exits 2.
  assert.equal(runCli(["fmt", "--target", "bogus", "--file", "test/fixtures/wasm/sum-loop.hex"]).status, 2);
  assert.equal(runCli(["lint", "--target", "bogus", "--file", "test/fixtures/wasm/sum-loop.hex"]).status, 2);
  assert.equal(runCli(["lint-offsets", "--target", "bogus", "--file", "test/fixtures/wasm/sum-loop.hex"]).status, 2);
});

test("wasm lint caps output when packed instructions share a large comment", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-lint-cap-"));
  try {
    // 2500 packed non-minimal LEB128 instructions + 20 KB comment on a single line.
    const packedLeb = new Array<string>(2500).fill("41 80 00").join(" ");
    const bigComment = "a".repeat(20000);
    const lebFile = join(dir, "packed-leb.hex");
    writeFileSync(lebFile, "0000: " + packedLeb + " ; " + bigComment + "\n");

    const lintRes = runCli(["lint", "--target", "wasm32-core", "--file", lebFile, "--json"]);
    assert.equal(lintRes.status, 0, lintRes.stderr);
    assert.ok(
      lintRes.stdout.length < 2 * 1024 * 1024,
      `wasm lint output must stay bounded, got ${String(lintRes.stdout.length)} bytes`,
    );
    const lintRep = JSON.parse(lintRes.stdout) as { advisories: { authorComment: string }[] };
    assert.ok(lintRep.advisories.length > 0 && lintRep.advisories.length <= 2000);
    assert.ok((lintRep.advisories[0]?.authorComment.length ?? 0) <= 260);
    assert.equal(lintRep.advisories[1]?.authorComment, "");

    // 2500 packed out-of-range branches + 20 KB comment on a single line.
    const packedBr = new Array<string>(2500).fill("0c 05").join(" ");
    const brFile = join(dir, "packed-br.hex");
    writeFileSync(brFile, "0000: " + packedBr + " ; " + bigComment + "\n");

    const offRes = runCli(["lint-offsets", "--target", "wasm32-core", "--file", brFile, "--json"]);
    assert.equal(offRes.status, 1);
    assert.ok(
      offRes.stdout.length < 2 * 1024 * 1024,
      `wasm lint-offsets output must stay bounded, got ${String(offRes.stdout.length)} bytes`,
    );
    const offRep = JSON.parse(offRes.stdout) as { problems: { code: string; authorComment: string }[] };
    assert.ok(offRep.problems.length <= 2001);
    assert.equal(offRep.problems[offRep.problems.length - 1]?.code, "wasm-lint-budget");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
