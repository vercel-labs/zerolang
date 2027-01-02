/**
 * Tests for `zero fmt --fix-sizes` on WebAssembly `.hex` module sources (`src/wasm/fix-sizes.ts`).
 * Covers positive edits, LEB128 width crossings, placeholders, padded/unpadded preservation,
 * multi-section modules, wasm64 and threads targets, `--check` idempotency, and fail-closed
 * refusal cases. Runs under both Node and `ZERO_BIN=dist/zero`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-fix-sizes-"));
}

type FmtJson = {
  ok: boolean;
  code: string;
  message: string;
  changed?: boolean;
  check?: boolean;
  line?: number | null;
  bytes?: number;
  fix_sizes?: boolean;
  sizes_fixed?: number;
  sections_fixed?: number;
  bodies_fixed?: number;
  placeholders_filled?: number;
  all_padded_sizes?: boolean;
  verified?: boolean;
};

test("positive edit: inserting and deleting bytes recomputes body size, section size, and offset rulers", () => {
  const dir = fresh();
  try {
    // Original add(i32, i32) -> i32 module had body_size=7, code_size=9.
    // Author inserted `41 01 6a` (i32.const 1; i32.add) without updating sizes or rulers.
    const edited = [
      "0000: 00 61 73 6d 01 00 00 00 ; wasm header",
      "0008: 01 07                   ; type section (size 7)",
      "000a: 01 60 02 7f 7f 01 7f    ; (i32, i32) -> i32",
      "0011: 03 02                   ; function section",
      "0013: 01 00                   ; func 0 -> type 0",
      "0015: 07 07                   ; export section",
      "0017: 01 03 61 64 64 00 00    ; export add",
      "001e: 0a 09                   ; stale code section size",
      "0020: 01                      ; 1 function body",
      "0021: 07                      ; stale body_size (was 7, now 10)",
      "0022: 00                      ; 0 locals",
      "0023: 20 00                   ; local.get 0",
      "0025: 20 01                   ; local.get 1",
      "0027: 6a                      ; i32.add",
      "0028: 41 01                   ; i32.const 1 (added)",
      "0028: 6a                      ; i32.add (added)",
      "0028: 0b                      ; end (stale ruler)",
      "",
    ].join("\n");
    const file = join(dir, "add_plus_one.hex");
    writeFileSync(file, edited);

    // --check fails closed without touching the file.
    const checkBefore = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--check", "--file", file]);
    assert.equal(checkBefore.status, 1, checkBefore.stdout + checkBefore.stderr);
    const checkReport = JSON.parse(checkBefore.stdout) as FmtJson;
    assert.equal(checkReport.ok, false);
    assert.equal(checkReport.code, "not-formatted");
    assert.equal(checkReport.fix_sizes, true);
    assert.equal(checkReport.sizes_fixed, 2);
    assert.equal(checkReport.sections_fixed, 1);
    assert.equal(checkReport.bodies_fixed, 1);
    assert.equal(checkReport.verified, true);
    assert.match(checkReport.message, /--fix-sizes/);
    assert.equal(readFileSync(file, "utf8"), edited);

    // Apply --fix-sizes.
    const fixed = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", file]);
    assert.equal(fixed.status, 0, fixed.stdout + fixed.stderr);
    const report = JSON.parse(fixed.stdout) as FmtJson;
    assert.equal(report.ok, true);
    assert.equal(report.code, "formatted");
    assert.equal(report.changed, true);
    assert.equal(report.sizes_fixed, 2);
    assert.equal(report.all_padded_sizes, false);
    assert.equal(report.verified, true);

    const after = readFileSync(file, "utf8");
    assert.match(after, /^001e: 0a 0c/m);
    assert.match(after, /^0021: 0a/m);
    assert.match(after, /^002b: 0b/m);

    // Idempotent under both fmt --fix-sizes --check and plain fmt --check.
    const recheckFix = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--check", "--file", file]);
    assert.equal(recheckFix.status, 0, recheckFix.stdout + recheckFix.stderr);
    assert.equal((JSON.parse(recheckFix.stdout) as FmtJson).changed, false);

    const recheckFmt = runCli(["fmt", "--target", "wasm32-core", "--check", "--file", file]);
    assert.equal(recheckFmt.status, 0, recheckFmt.stdout + recheckFmt.stderr);

    // Passes validate-wasm and lint-offsets.
    const val = runCli(["validate-wasm", "--target", "wasm32-core", "--file", file]);
    assert.equal(val.status, 0, val.stdout + val.stderr);

    const lintOff = runCli(["lint-offsets", "--target", "wasm32-core", "--file", file]);
    assert.equal(lintOff.status, 0, lintOff.stdout + lintOff.stderr);

    // Pack and execute on built-in interpreter to confirm semantics: add(20, 21) + 1 = 42.
    const wasmOut = join(dir, "add_plus_one.wasm");
    const packed = runCli(["pack", "--file", file, "--out", wasmOut]);
    assert.equal(packed.status, 0, packed.stdout + packed.stderr);
    const traced = runCli(["trace", "--wasm", wasmOut, "--invoke", "add", "--arg", "i32:20", "--arg", "i32:21"]);
    assert.equal(traced.status, 0, traced.stdout + traced.stderr);
    const traceJson = JSON.parse(traced.stdout) as { status: string; values: { dec: string }[] };
    assert.equal(traceJson.status, "returned");
    assert.equal(traceJson.values[0]?.dec, "42");

    // Now delete the added 3 bytes and shrink back to body_size = 7.
    const shrunkText = after
      .split("\n")
      .filter((line) => !line.includes("(added)"))
      .join("\n");
    writeFileSync(file, shrunkText);
    const shrunk = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", file]);
    assert.equal(shrunk.status, 0, shrunk.stdout + shrunk.stderr);
    const afterShrink = readFileSync(file, "utf8");
    assert.match(afterShrink, /^001e: 0a 09/m);
    assert.match(afterShrink, /^0021: 07/m);
    assert.match(afterShrink, /^0028: 0b/m);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--file", file]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("LEB128 width crossing: growing body across 127 -> 128+ bytes updates body_size and code section size", () => {
  const dir = fresh();
  try {
    // 130 nops (0x01) + locals (0x00) + end (0x0b) = 132 bytes (2-byte LEB128: 84 01).
    // Code section payload = 1 (count) + 2 (body_size LEB) + 132 = 135 bytes (2-byte LEB128: 87 01).
    const nops = Array.from({ length: 130 }, () => "01").join(" ");
    const src = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 04 01 60 00 00",
      "000e: 03 02 01 00",
      "0012: 0a 04 ; stale 1-byte code section size",
      "0014: 01    ; 1 body",
      "0015: 02    ; stale 1-byte body size",
      "0016: 00    ; 0 locals",
      "0017: " + nops,
      "0099: 0b    ; end",
      "",
    ].join("\n");
    const file = join(dir, "cross.hex");
    writeFileSync(file, src);

    const res = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", file]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const out = readFileSync(file, "utf8");
    assert.match(out, /^0012: 0a 87 01/m);
    assert.match(out, /^0016: 84 01/m);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--file", file]).status, 0);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--check", "--file", file]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("placeholders: ??, ?? ?? ?? ?? ??, numeric zero placeholders, and ????: rulers", () => {
  const dir = fresh();
  try {
    // Unpadded ?? placeholders + ????: placeholder rulers.
    const unpadded = [
      "????: 00 61 73 6d 01 00 00 00 ; header",
      "????: 01 ??                   ; type section",
      "????: 01 60 02 7f 7f 01 7f    ; (i32, i32) -> i32",
      "????: 03 ??                   ; function section",
      "????: 01 00                   ; func 0 -> type 0",
      "????: 07 ??                   ; export section",
      "????: 01 03 61 64 64 00 00    ; export add",
      "????: 0a ??                   ; code section",
      "????: 01                      ; 1 body",
      "????: ??                      ; body size",
      "????: 00 20 00 20 01 6a 0b    ; body",
      "",
    ].join("\n");
    const f1 = join(dir, "ph-unpadded.hex");
    writeFileSync(f1, unpadded);
    const r1 = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", f1]);
    assert.equal(r1.status, 0, r1.stdout + r1.stderr);
    const j1 = JSON.parse(r1.stdout) as FmtJson;
    assert.equal(j1.placeholders_filled, 5);
    assert.equal(j1.sections_fixed, 4);
    assert.equal(j1.bodies_fixed, 1);
    assert.equal(j1.all_padded_sizes, false);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--file", f1]).status, 0);

    // 5-byte padded placeholders (`?? ?? ?? ?? ??`, packed `??????????`, and numeric `80 80 80 80 00`).
    const padded = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 ?? ?? ?? ?? ??       ; type section",
      "000e: 01 60 00 01 7f",
      "0013: 03 ??????????           ; function section (packed placeholder)",
      "0019: 01 00",
      "001b: 0a 80 80 80 80 00       ; numeric 5-byte zero placeholder",
      "0021: 01",
      "0022: ??                      ; short placeholder inherits 5-byte padded file style",
      "0023: 00 41 2a 0f 00 0b",
      "",
    ].join("\n");
    const f2 = join(dir, "ph-padded.hex");
    writeFileSync(f2, padded);
    const r2 = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", f2]);
    assert.equal(r2.status, 0, r2.stdout + r2.stderr);
    const j2 = JSON.parse(r2.stdout) as FmtJson;
    assert.equal(j2.placeholders_filled, 3);
    assert.equal(j2.all_padded_sizes, true);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--require-padded", "--file", f2]).status, 0);

    // Numeric 1-byte zero placeholders `00` upgraded to padded with --require-padded.
    const zeroUnpadded = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 00 01 60 00 00",
      "000e: 03 00 01 00",
      "0012: 0a 00 01 00 00 0b",
      "",
    ].join("\n");
    const f3 = join(dir, "zero-require-padded.hex");
    writeFileSync(f3, zeroUnpadded);
    const r3 = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--require-padded", "--file", f3]);
    assert.equal(r3.status, 0, r3.stdout + r3.stderr);
    const j3 = JSON.parse(r3.stdout) as FmtJson;
    assert.equal(j3.all_padded_sizes, true);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--require-padded", "--file", f3]).status, 0);

    // Multi-line split padded size field splices cleanly without leaving orphan bytes.
    const splitSize = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 80 80 ; first half of padded size",
      "000b: 80 80 00",
      "000e: 01 60 00 00",
      "0012: 03 80 80 80 80 00",
      "0018: 01 00",
      "001a: 0a 80 80 80 80 00",
      "0020: 01",
      "0021: 80 80 80 80 00",
      "0026: 00 0b",
      "",
    ].join("\n");
    const f4 = join(dir, "split-size.hex");
    writeFileSync(f4, splitSize);
    const r4 = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--require-padded", "--file", f4]);
    assert.equal(r4.status, 0, r4.stdout + r4.stderr);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--require-padded", "--file", f4]).status, 0);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--check", "--file", f4]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("multi-section module (type, function, table, memory, global, export, start, element, data_count, code, data, custom)", () => {
  const dir = fresh();
  try {
    // Two functions: func 0 is a loop-based helper, func 1 calls func 0 and returns an i32.
    // Includes sections 1, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11, and 0 (custom with explicit size).
    const multi = [
      "0000: 00 61 73 6d 01 00 00 00     ; header",
      "0008: 01 ??                       ; type section",
      "000a: 02                          ; 2 types",
      "000b: 60 00 00                    ; T0: () -> ()",
      "000e: 60 01 7f 01 7f              ; T1: (i32) -> i32",
      "0013: 03 ??                       ; function section",
      "0015: 02 00 01                    ; F0 -> T0, F1 -> T1",
      "0018: 04 ??                       ; table section",
      "001a: 01 70 01 01 01              ; 1 funcref table [1..1]",
      "001f: 05 ??                       ; memory section",
      "0021: 01 01 01 01                 ; 1 memory [1..1]",
      "0025: 06 ??                       ; global section",
      "0027: 01 7f 01 41 05 0b           ; mut i32 = 5",
      "002d: 07 ??                       ; export section",
      "002f: 01 03 72 75 6e 00 01        ; export run -> F1",
      "0036: 08 ??                       ; start section",
      "0038: 00                          ; start = F0",
      "0039: 09 ??                       ; element section",
      "003b: 01 00 41 00 0b 01 00        ; active table 0 offset 0 -> [F0]",
      "0042: 0c ??                       ; data_count section",
      "0044: 01                          ; 1 data segment",
      "0045: 0a ??                       ; code section",
      "0047: 02                          ; 2 bodies",
      "0048: ??                          ; F0 body_size",
      "0049: 00 02 40 03 40 0c 01 0b 0b 0b ; block/loop/br 1/end/end/end",
      "0053: ??                          ; F1 body_size",
      "0054: 00                          ; 0 locals",
      "0055: 20 00                       ; local.get 0",
      "0057: 04 7f                       ; if (result i32)",
      "0059: 23 00                       ; global.get 0",
      "005b: 05                          ; else",
      "005c: 41 00                       ; i32.const 0",
      "005e: 0b                          ; end if",
      "005f: 0b                          ; end func",
      "0060: 0b ??                       ; data section",
      "0062: 01 00 41 00 0b 04 74 65 73 74 ; 1 active segment \"test\" at 0",
      "006c: 00 06                       ; custom section (explicit size 6)",
      "006e: 04 6e 61 6d 65 00           ; name=\"name\", 1 byte payload",
      "",
    ].join("\n");
    const file = join(dir, "multi.hex");
    writeFileSync(file, multi);

    const res = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", file]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const report = JSON.parse(res.stdout) as FmtJson;
    assert.equal(report.ok, true);
    assert.equal(report.placeholders_filled, 13);
    assert.equal(report.verified, true);

    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--file", file]).status, 0);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--check", "--file", file]).status, 0);
    assert.equal(runCli(["lint-offsets", "--target", "wasm32-core", "--file", file]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("real-world padded multi-function module: editing ocean.hex recomputes sizes and 700+ rulers in one pass", () => {
  const dir = fresh();
  try {
    const oceanPath = join(ROOT, "examples", "ocean-wasm", "src", "wasm32", "ocean.hex");
    const original = readFileSync(oceanPath, "utf8");
    // Insert a 2-byte `01 01` (nop; nop) right before `0158: 0f ; return` in Func 0,
    // without touching Func 0's body_size, Code section size, or any ruler after it.
    const needle = "0158: 0f";
    assert.equal(original.includes(needle), true);
    const edited = original.replace(needle, "0158: 01 01 ; added nops\n0158: 0f");
    const copyPath = join(dir, "ocean-edited.hex");
    writeFileSync(copyPath, edited);

    // Before --fix-sizes, validate-wasm fails because Func 0 grew by 2 bytes.
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-browser", "--require-padded", "--file", copyPath]).status, 1);

    // One pass of --fix-sizes repairs Func 0 body_size, Code section size, and all ~600 rulers after it.
    const fixed = runCli(["fmt", "--target", "wasm32-browser", "--fix-sizes", "--require-padded", "--file", copyPath]);
    assert.equal(fixed.status, 0, fixed.stdout + fixed.stderr);
    const report = JSON.parse(fixed.stdout) as FmtJson;
    assert.equal(report.ok, true);
    assert.equal(report.sizes_fixed, 2);
    assert.equal(report.sections_fixed, 1);
    assert.equal(report.bodies_fixed, 1);
    assert.equal(report.all_padded_sizes, true);
    assert.equal(report.verified, true);

    assert.equal(runCli(["validate-wasm", "--target", "wasm32-browser", "--require-padded", "--file", copyPath]).status, 0);
    assert.equal(runCli(["fmt", "--target", "wasm32-browser", "--check", "--file", copyPath]).status, 0);
    assert.equal(runCli(["lint-offsets", "--target", "wasm32-browser", "--file", copyPath]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("profiles, wasm64, and threads targets", () => {
  const dir = fresh();
  try {
    // SIMD module: refused by default leaf profile on wasm32-core, accepted with simd profile.
    const simdMod = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 ?? 01 60 00 01 7f",
      "000f: 03 ?? 01 00",
      "0013: 0a ?? 01 ?? 00 fd 0c 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 fd 1b 00 0b",
      "",
    ].join("\n");
    const simdFile = join(dir, "simd.hex");
    writeFileSync(simdFile, simdMod);

    const leafFail = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", simdFile]);
    assert.equal(leafFail.status, 1, leafFail.stdout + leafFail.stderr);
    assert.equal(readFileSync(simdFile, "utf8"), simdMod, "refused write must leave file untouched");

    const simdOk = runCli([
      "fmt", "--target", "wasm32-core", "--profile", "zerolang-wasm32-simd-v1", "--fix-sizes", "--file", simdFile,
    ]);
    assert.equal(simdOk.status, 0, simdOk.stdout + simdOk.stderr);
    assert.equal(
      runCli(["validate-wasm", "--target", "wasm32-core", "--profile", "zerolang-wasm32-simd-v1", "--file", simdFile]).status,
      0,
    );

    // wasm64-core module with Memory64 limits (0x05) and 64-bit i64.const load offset.
    const wasm64Mod = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 ?? 01 60 00 01 7f",
      "000f: 03 ?? 01 00",
      "0013: 05 ?? 01 05 01 01",
      "0019: 0a ?? 01 ?? 00 42 00 28 02 00 0b",
      "",
    ].join("\n");
    const wasm64File = join(dir, "mem64.hex");
    writeFileSync(wasm64File, wasm64Mod);
    const r64 = runCli(["fmt", "--target", "wasm64-core", "--fix-sizes", "--file", wasm64File]);
    assert.equal(r64.status, 0, r64.stdout + r64.stderr);
    assert.equal(runCli(["validate-wasm", "--target", "wasm64-core", "--file", wasm64File]).status, 0);

    // wasm32-core-threads module with shared memory (0x03) and i32.atomic.load (0xfe 0x10).
    const threadsMod = [
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 ?? 01 60 00 01 7f",
      "000f: 03 ?? 01 00",
      "0013: 05 ?? 01 03 01 01",
      "0019: 0a ?? 01 ?? 00 41 00 fe 10 02 00 0b",
      "",
    ].join("\n");
    const threadsFile = join(dir, "threads.hex");
    writeFileSync(threadsFile, threadsMod);
    const rThr = runCli(["fmt", "--target", "wasm32-core-threads", "--fix-sizes", "--file", threadsFile]);
    assert.equal(rThr.status, 0, rThr.stdout + rThr.stderr);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core-threads", "--file", threadsFile]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("failure cases refuse to write and leave the input file untouched", () => {
  const dir = fresh();
  try {
    const cases: { name: string; content: string; expectedCode: string }[] = [
      {
        name: "stack underflow fails verification",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? 01 60 00 01 7f",
          "000f: 03 ?? 01 00",
          "0013: 0a ?? 01 ?? 00 6a 0b",
          "",
        ].join("\n"),
        expectedCode: "wasm-type-mismatch",
      },
      {
        name: "slot capacity overflow under leaf profile refuses write",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? 01 60 00 00",
          "000e: 03 ?? 01 00",
          "0012: 0a ?? 01 ?? 00 " + Array.from({ length: 4100 }, () => "01").join(" ") + " 0b",
          "",
        ].join("\n"),
        expectedCode: "capacity-overflow",
      },
      {
        name: "unknown opcode fails decode",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? 01 60 00 00",
          "000e: 03 ?? 01 00",
          "0012: 0a ?? 01 ?? 00 fe 00 0b",
          "",
        ].join("\n"),
        expectedCode: "wasm-unknown-opcode",
      },
      {
        name: "missing closing end",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? 01 60 00 00",
          "000e: 03 ?? 01 00",
          "0012: 0a ?? 01 ?? 00 01",
          "",
        ].join("\n"),
        expectedCode: "wasm-missing-end",
      },
      {
        name: "function vs code count mismatch",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? 01 60 00 00",
          "000e: 03 ?? 02 00 00",
          "0013: 0a ?? 01 ?? 00 0b",
          "",
        ].join("\n"),
        expectedCode: "wasm-func-code-mismatch",
      },
      {
        name: "placeholder in wasm header",
        content: "0000: ?? 61 73 6d 01 00 00 00\n",
        expectedCode: "wasm-invalid-placeholder",
      },
      {
        name: "placeholder as section ID",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: ?? 04 01 60 00 00",
          "",
        ].join("\n"),
        expectedCode: "wasm-invalid-placeholder",
      },
      {
        name: "placeholder inside instruction operand",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? 01 60 00 01 7f",
          "000f: 03 ?? 01 00",
          "0013: 0a ?? 01 ?? 00 41 ?? 0b",
          "",
        ].join("\n"),
        expectedCode: "wasm-invalid-placeholder",
      },
      {
        name: "placeholder mixed with numeric LEB128",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 84 ?? 01 60 00 00",
          "",
        ].join("\n"),
        expectedCode: "wasm-invalid-placeholder",
      },
      {
        name: "placeholder longer than 5 bytes",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 01 ?? ?? ?? ?? ?? ?? 01 60 00 00",
          "",
        ].join("\n"),
        expectedCode: "leb128-overflow",
      },
      {
        name: "placeholder on custom section",
        content: [
          "0000: 00 61 73 6d 01 00 00 00",
          "0008: 00 ?? 04 6e 61 6d 65 00",
          "",
        ].join("\n"),
        expectedCode: "wasm-custom-section-placeholder",
      },
      {
        name: "short standalone instruction fragment without wasm header",
        content: "0000: 20 00 20 01 6a 0b\n",
        expectedCode: "wasm-truncated",
      },
      {
        name: "standalone instruction fragment with >=8 bytes without wasm magic",
        content: "0000: 20 00 20 01 6a 41 01 6a 0b\n",
        expectedCode: "wasm-bad-magic",
      },
    ];

    for (let i = 0; i < cases.length; i++) {
      const c = cases[i]!;
      const p = join(dir, `fail-${String(i)}.hex`);
      writeFileSync(p, c.content);
      const res = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--file", p]);
      assert.equal(res.status, 1, `${c.name}: ${res.stdout} ${res.stderr}`);
      const parsed = JSON.parse(res.stdout) as FmtJson;
      assert.equal(parsed.ok, false, c.name);
      assert.equal(parsed.code, c.expectedCode, `${c.name}: got ${parsed.code} (${parsed.message})`);
      assert.equal(readFileSync(p, "utf8"), c.content, `${c.name}: file must remain unchanged`);
    }

    // Usage errors exit 2.
    const dummy = join(dir, "dummy.hex");
    writeFileSync(dummy, "0000: 00 61 73 6d 01 00 00 00\n");
    assert.equal(runCli(["fmt", "--fix-sizes", "--file", dummy]).status, 2);
    assert.equal(runCli(["fmt", "--target", "linux-x86_64", "--fix-sizes", "--file", dummy]).status, 2);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--require-padded", "--file", dummy]).status, 2);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--profile", "zerolang-wasm32-leaf-v1", "--file", dummy]).status, 2);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--profile", "bogus", "--file", dummy]).status, 2);
    assert.equal(
      runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--profile", "zerolang-wasm64-leaf-v1", "--file", dummy]).status,
      2,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("data span edits with unchanged LEB128 width rewrite stale data rulers", () => {
  const dir = fresh();
  try {
    // Padded module where section 11 lives under `; data:` and an edit inside the data span
    // grew seg 0 from 2 bytes to 4 bytes without changing any LEB128 width (all 5-byte padded).
    const src = [
      "0000: 00 61 73 6d 01 00 00 00     ; header",
      "0008: 01 84 80 80 80 00           ; type section",
      "000e: 01 60 00 00                 ; () -> ()",
      "0012: 03 82 80 80 80 00           ; function section",
      "0018: 01 00                       ; F0 -> T0",
      "001a: 05 84 80 80 80 00           ; memory section",
      "0020: 01 01 01 01                 ; 1 memory [1..1]",
      "0024: 0a 88 80 80 80 00           ; code section",
      "002a: 01                          ; 1 body",
      "002b: 82 80 80 80 00              ; body_size = 2",
      "0030: 00 0b                       ; empty body",
      "0032: 0b 88 80 80 80 00           ; data: data section (stale size 8, now 10)",
      "0038: 01 00 41 00 0b 04           ; seg 0 header (grew from 2 to 4 bytes)",
      "003e: 61 62 63 64                 ; payload \"abcd\" (4 bytes)",
      "003e: 00 00                       ; stale ruler (should be 0042, not part of seg 0)",
      "",
    ].join("\n");
    // Adjust: seg 0 with 6 bytes across two lines so line 2 has a stale ruler 003e instead of 0042.
    const validSrc = src
      .replace("0038: 01 00 41 00 0b 04", "0038: 01 00 41 00 0b 06")
      .replace("stale ruler (should be 0042, not part of seg 0)", "stale ruler (should be 0042)");
    const file = join(dir, "data-span-stale.hex");
    writeFileSync(file, validSrc);

    const res = runCli(["fmt", "--target", "wasm32-core", "--fix-sizes", "--require-padded", "--file", file]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const out = readFileSync(file, "utf8");
    assert.match(out, /^0042: 00 00/m);
    assert.equal(runCli(["validate-wasm", "--target", "wasm32-core", "--require-padded", "--file", file]).status, 0);
    assert.equal(runCli(["lint-offsets", "--target", "wasm32-core", "--file", file]).status, 0);
    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--check", "--file", file]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
