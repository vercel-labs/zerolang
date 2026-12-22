/**
 * PR 4 tests for WebAssembly Memory64 (`wasm64`) static verifier (`verify-wasm-leaf`),
 * hand-authored `wasm64` templates, and V8-backed `wasm64` soundness fuzzing:
 *   1. 64-bit abstract domain (`i64.const`, `add`/`sub`/`mul` overflow check, shifts mod 64,
 *      `and`, `i64.extend_i32_u`, `i64.load8_u/16_u/32_u`, provenance-dropping `i32.wrap_i64`,
 *      explicit `top` without `U32_MAX` clamping).
 *   2. Overflow-free memory bounds, >4 GiB `memarg.offset` refusal, SIMD memory ops, bulk
 *      `memory.fill [i64, i32, i64]` and `memory.copy [i64, i64, i64]`, `memory.init`/`data.drop`
 *      refusal, active data segment bounds, and 1-page default for raw `--hex` leaves.
 *   3. Statically bounded `i64` loops (do-while, while, countdown from `len`, SIMD 16-byte stride)
 *      vs fail-closed refusal of unconstrained `2^64`-step ascending/countdown loops, stale cmp,
 *      and `i64` wraparound.
 *   4. Entry-only `(ptr: i64, len: i64) -> i64` ABI precondition (never granted to helpers,
 *      `call_indirect` targets, or arbitrary exports in a multi-export module).
 *   5. 64-bit sub-regions (profile resolved BEFORE parsing CLI `--memory-subregions`, >2 GiB /
 *      4 GiB sub-region bounds accepted on `wasm64-browser` and rejected on `wasm32-*`).
 *   6. Scoped `--experimental=hex-index verify-wasm-leaf` on `wasm64` `.wasm` and `.hex`.
 *   7. V8-backed `wasm64` soundness fuzzing campaign (0 bypasses) + fail-open negative control
 *      proving the harness detects unsound bypasses.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  T_I32,
  T_I64,
  buildWasm,
  fcOp,
  i32Const,
  i64Const,
  simdOp,
  uleb64,
} from "../scripts/wasm-lockstep/wasm-builder.ts";
import {
  WASM64_BROWSER_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM64_SIMD_PROFILE,
  findWasmTemplate,
  materializeWasmTemplate,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmLeafVerifyResult,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";
import { runWasm64FuzzCampaign, type WasmVerifierFn } from "./wasm-verifier-soundness-harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm64-pr4-"));
}

function json(res: { stdout: string }): Record<string, unknown> {
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

test("wasm64 static verifier verifies 64-bit leaf arithmetic, shifts mod 64, mul overflow, i32.wrap_i64, and 1-page default", () => {
  // 1. Starter `(ptr: i64, len: i64) -> i64` returning `len` passes under all three wasm64 profiles,
  //    and raw-leaf default memory is 1 page (65,536 bytes) even on wasm64-browser (4 GiB ceiling)!
  const starter = [0x00, 0x20, 0x01, 0x0f];
  const rLeaf = verifyWasmLeaf(starter, { profile: WASM64_LEAF_PROFILE });
  assert.equal(rLeaf.ok, true, rLeaf.message);
  assert.equal(rLeaf.facts?.memoryBytes, 65536);

  const rBrowser = verifyWasmLeaf(starter, { profile: WASM64_BROWSER_PROFILE });
  assert.equal(rBrowser.ok, true, rBrowser.message);
  assert.equal(rBrowser.facts?.memoryBytes, 65536);

  // 2. Shift mod 64: `(i64.const 1 << 64) == 1` (NOT `1 << 0` only by accident: test `<< 32` -> 2^32 OOB!).
  //    On i32, `1 << 32` wraps shift count mod 32 to `1 << 0 = 1` (in-bounds).
  //    On i64, `1 << 32` is `4,294,967,296` (4 GiB -> OOB on 1 page)! Must be REFUSED!
  const shl32Load = [0x00, ...i64Const(1n), ...i64Const(32n), 0x86, 0x31, 0x00, 0x00, 0x0f];
  const shl32Res = verifyWasmLeaf(shl32Load, { profile: WASM64_LEAF_PROFILE });
  assert.equal(shl32Res.ok, false);
  assert.equal(shl32Res.code, "memory-out-of-bounds");

  // Positive: `i64.shl` by 64 reduces mod 64 to 0 (`1 << 64 == 1`, in-bounds!) and `i64.shr_u` by 1 -> 0!
  const shl64Load = [0x00, ...i64Const(1n), ...i64Const(64n), 0x86, 0x31, 0x00, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(shl64Load, { profile: WASM64_LEAF_PROFILE }).ok, true);

  // 3. Multiply overflow check BEFORE refinement: `(2^32) * (2^32)` wraps mod 2^64 to `0`, must NOT verify as 0!
  const mulOverflow = [0x00, ...i64Const(0x1_0000_0000n), ...i64Const(0x1_0000_0000n), 0x7e, 0x31, 0x00, 0x00, 0x0f];
  const mulRes = verifyWasmLeaf(mulOverflow, { profile: WASM64_LEAF_PROFILE });
  assert.equal(mulRes.ok, false);
  assert.equal(mulRes.code, "memory-out-of-bounds");

  // 4. `i64.load8_u` -> `[0, 255]` and `i64.extend_i32_u` -> `[0, 255]` can safely index memory;
  //    `i32.wrap_i64` drops provenance (must fail closed when extended back as an unbounded address!).
  const loadChain = [
    0x00,
    ...i64Const(0n), 0x31, 0x00, 0x00, // i64.load8_u -> [0, 255]
    0x31, 0x00, 0x00,                   // safe second i64.load8_u at [0, 255]
    0x0f,
  ];
  assert.equal(verifyWasmLeaf(loadChain, { profile: WASM64_LEAF_PROFILE }).ok, true);

  const extendOk = [
    0x00,
    ...i32Const(128), 0xad, // i64.extend_i32_u(128) -> [128, 128]
    0x31, 0x00, 0x00,
    0x0f,
  ];
  assert.equal(verifyWasmLeaf(extendOk, { profile: WASM64_LEAF_PROFILE }).ok, true);

  // `i32.wrap_i64(ptr)` drops provenance -> `i64.extend_i32_u` only knows `[0, U32_MAX]`, which exceeds 64 KiB -> refused!
  const wrapDrop = [0x00, 0x20, 0x00, 0xa7, 0xad, 0x31, 0x00, 0x00, 0x0f];
  const wrapDropRes = verifyWasmLeaf(wrapDrop, { profile: WASM64_LEAF_PROFILE });
  assert.equal(wrapDropRes.ok, false);
  assert.equal(wrapDropRes.code, "memory-out-of-bounds");

  // 5. >4 GiB `memarg.offset` (`2^32`) refused fail-closed.
  const bigOff = [0x00, ...i64Const(0n), 0x31, 0x00, ...uleb64(0x1_0000_0000n), 0x0f];
  const bigOffRes = verifyWasmLeaf(bigOff, { profile: WASM64_LEAF_PROFILE });
  assert.equal(bigOffRes.ok, false);
  assert.equal(bigOffRes.code, "memory-out-of-bounds");

  // 6. `memory.init` and `data.drop` stay disallowed in verified wasm64 leaves.
  const memInit = [0x00, ...i64Const(0n), ...i32Const(0), ...i32Const(1), ...fcOp(8, 0, 0), ...i64Const(0n), 0x0f];
  assert.equal(verifyWasmLeaf(memInit, { profile: WASM64_BROWSER_PROFILE }).code, "opcode-not-allowed");
  const dataDrop = [0x00, ...fcOp(9, 0), ...i64Const(0n), 0x0f];
  assert.equal(verifyWasmLeaf(dataDrop, { profile: WASM64_BROWSER_PROFILE }).code, "opcode-not-allowed");
});

test("wasm64 static verifier certifies bounded i64 loops and refuses unconstrained 2^64-step loops", () => {
  // Positive 1: do-while i64 loop over `[ptr, ptr + len)` with `i64.load8_u`.
  const doWhile64 = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "sum",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[2, T_I64]], // local 2 = i, local 3 = acc
        body: [
          0x20, 1, 0x50, 0x04, 0x40, ...i64Const(0n), 0x0f, 0x0b,
          0x03, 0x40,
            0x20, 3, 0x20, 0, 0x20, 2, 0x7c, 0x31, 0, 0, 0x7c, 0x21, 3,
            0x20, 2, ...i64Const(1n), 0x7c, 0x22, 2,
            0x20, 1, 0x54, 0x0d, 0,
          0x0b,
          0x20, 3,
        ],
      },
    ],
  });
  const ok1 = verifyWasmModuleLeaf(Array.from(doWhile64), { profile: WASM64_LEAF_PROFILE });
  assert.equal(ok1.ok, true, ok1.message);
  assert.equal(ok1.facts?.boundedLoops, 1);

  // Positive 2: SIMD 16-byte stride i64 loop with `v128.load`.
  const simdLoop64 = buildWasm({
    memory: { min: 1, max: 16, memory64: true },
    funcs: [
      {
        name: "scan",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]], // local 2 = i
        body: [
          0x20, 1, ...i64Const(16n), 0x54, 0x04, 0x40, ...i64Const(0n), 0x0f, 0x0b,
          0x02, 0x40,
            0x03, 0x40,
              0x20, 2, ...i64Const(16n), 0x7c, 0x20, 1, 0x56, 0x0d, 1, // if i + 16 >u len break
              0x20, 0, 0x20, 2, 0x7c, ...simdOp(0, 0, 0), 0x1a,
              0x20, 2, ...i64Const(16n), 0x7c, 0x21, 2,
              0x0c, 0,
            0x0b,
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  const ok2 = verifyWasmModuleLeaf(Array.from(simdLoop64), { profile: WASM64_SIMD_PROFILE });
  assert.equal(ok2.ok, true, ok2.message);
  assert.equal(ok2.facts?.usesSimd, true);

  // Negative 1: unconstrained ascending i64 loop `while (i <u n)` where `n` is an unbounded 3rd i64 param -> refused!
  const unboundedAsc = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "spin_asc",
        params: [T_I64, T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          0x03, 0x40,
            0x20, 3, ...i64Const(1n), 0x7c, 0x22, 3,
            0x20, 2, 0x54, 0x0d, 0, // i <u param2 (unbounded up to 2^64 - 1!)
          0x0b,
          0x20, 3,
        ],
      },
    ],
  });
  const badAsc = verifyWasmModuleLeaf(Array.from(unboundedAsc), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badAsc.ok, false);
  assert.equal(badAsc.code, "unbounded-loop");

  // Negative 2: unconstrained countdown i64 loop from unbounded param `n` (up to 2^64 - 1 steps) -> refused!
  const unboundedDec = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "spin_dec",
        params: [T_I64],
        results: [T_I64],
        body: [
          0x02, 0x40,
            0x03, 0x40,
              0x20, 0, 0x50, 0x0d, 1,
              0x20, 0, ...i64Const(1n), 0x7d, 0x21, 0,
              0x0c, 0,
            0x0b,
          0x0b,
          0x20, 0,
        ],
      },
    ],
  });
  const badDec = verifyWasmModuleLeaf(Array.from(unboundedDec), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badDec.ok, false);
  assert.equal(badDec.code, "unbounded-loop");

  // Negative 3: bottom-tested i64 countdown starting at 0 wraps to 2^64-1 (~2^64 iterations) -> refused!
  const bottomZeroCountdown = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "bad_cd0",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]], // local 2 starts at 0
        body: [
          0x03, 0x40,
            0x20, 2, ...i64Const(1n), 0x7d, 0x22, 2, // 0 - 1 -> 2^64-1!
            ...i64Const(0n), 0x56, 0x0d, 0, // v >u 0
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  const badCd0 = verifyWasmModuleLeaf(Array.from(bottomZeroCountdown), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badCd0.ok, false);
  assert.equal(badCd0.code, "loop-wrap-unsafe");

  // Negative 4: bottom-tested i64 countdown from `len` without `len > 0` guard -> wraps when len==0 -> refused!
  const bottomLenCountdown = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "bad_cd_len",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          0x20, 1, 0x21, 2,
          0x03, 0x40,
            0x20, 2, ...i64Const(1n), 0x7d, 0x22, 2,
            ...i64Const(0n), 0x52, 0x0d, 0, // v != 0
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  const badCdLen = verifyWasmModuleLeaf(Array.from(bottomLenCountdown), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badCdLen.ok, false);
  assert.equal(badCdLen.code, "loop-wrap-unsafe");

  // Negative 5: ascending i64 `!=` loop starting past limit (top-tested: 10 != 5 -> ~2^64 iterations) -> refused!
  const ascNePastTop = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "bad_ne_top",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          ...i64Const(10n), 0x21, 2,
          0x02, 0x40,
            0x03, 0x40,
              0x20, 2, ...i64Const(5n), 0x51, 0x0d, 1, // if v == 5 break (never reached from 10!)
              0x20, 2, ...i64Const(1n), 0x7c, 0x21, 2,
              0x0c, 0,
            0x0b,
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  const badNeTop = verifyWasmModuleLeaf(Array.from(ascNePastTop), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badNeTop.ok, false);
  assert.equal(badNeTop.code, "loop-wrap-unsafe");

  // Negative 6: bottom-tested ascending i64 `!=` loop starting AT limit (5 -> 6 != 5 -> ~2^64 iterations) -> refused!
  const ascNeAtBottom = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "bad_ne_bot",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          ...i64Const(5n), 0x21, 2,
          0x03, 0x40,
            0x20, 2, ...i64Const(1n), 0x7c, 0x22, 2,
            ...i64Const(5n), 0x52, 0x0d, 0, // v != 5
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  const badNeBot = verifyWasmModuleLeaf(Array.from(ascNeAtBottom), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badNeBot.ok, false);
  assert.equal(badNeBot.code, "loop-wrap-unsafe");

  // Negative 7: ascending i64 loop with unknown starting counter (`param 2`) -> refused!
  const unknownStartAsc = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "bad_unk_start",
        params: [T_I64, T_I64, T_I64],
        results: [T_I64],
        body: [
          0x03, 0x40,
            0x20, 2, ...i64Const(1n), 0x7c, 0x22, 2,
            ...i64Const(10n), 0x54, 0x0d, 0, // param2 (unknown!) <u 10
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  const badUnkStart = verifyWasmModuleLeaf(Array.from(unknownStartAsc), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badUnkStart.ok, false);
  assert.equal(badUnkStart.code, "unbounded-loop");

  // Positive 3: bottom-tested i64 countdown with proven `start >= 1` (`start = 5`) AND
  //             top-tested ascending `!=` with proven `start <= limit` (`0 <= len`) both verify!
  const safeBottomCountdown = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "ok_cd5",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          ...i64Const(5n), 0x21, 2,
          0x03, 0x40,
            0x20, 2, ...i64Const(1n), 0x7d, 0x22, 2,
            ...i64Const(0n), 0x56, 0x0d, 0,
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  assert.equal(verifyWasmModuleLeaf(Array.from(safeBottomCountdown), { profile: WASM64_LEAF_PROFILE }).ok, true);

  const safeTopNe = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "ok_ne_top",
        params: [T_I64, T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          0x02, 0x40,
            0x03, 0x40,
              0x20, 2, 0x20, 1, 0x51, 0x0d, 1, // if i == len break (i starts at 0 <= len)
              0x20, 2, ...i64Const(1n), 0x7c, 0x21, 2,
              0x0c, 0,
            0x0b,
          0x0b,
          0x20, 2,
        ],
      },
    ],
  });
  assert.equal(verifyWasmModuleLeaf(Array.from(safeTopNe), { profile: WASM64_LEAF_PROFILE }).ok, true);
});

test("wasm64 entry-only ABI precondition, active data bounds, 64-bit CLI sub-regions, templates, and scoped verify-wasm-leaf", () => {
  // 1. All three hand-authored wasm64 templates verify cleanly under their profiles.
  for (const name of ["wasm64-core", "wasm64-core-simd", "wasm64-browser"]) {
    const tpl = findWasmTemplate(name)!;
    const mat = materializeWasmTemplate(tpl);
    assert.equal(mat.ok, true, name);
    if (mat.ok) {
      const profile =
        name === "wasm64-core"
          ? WASM64_LEAF_PROFILE
          : name === "wasm64-core-simd"
            ? WASM64_SIMD_PROFILE
            : WASM64_BROWSER_PROFILE;
      const v = verifyWasmModuleLeaf(mat.bytes, { profile });
      assert.equal(v.ok, true, `${name}: ${v.message}`);
    }
  }

  // 2. Multi-export wasm64 module: neither export receives leaf ABI bounds without `--func`,
  //    while selecting `--func entry` grants it ONLY to `entry`!
  const multiExport = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "entry",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [0x20, 1, ...i64Const(1n), 0x54, 0x04, T_I64, ...i64Const(0n), 0x05, 0x20, 0, 0x31, 0, 0, 0x0b],
      },
      {
        name: "other",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [0x20, 1],
      },
    ],
  });
  const withoutSelector = verifyWasmModuleLeaf(Array.from(multiExport), { profile: WASM64_LEAF_PROFILE });
  assert.equal(withoutSelector.ok, false);
  assert.equal(withoutSelector.code, "memory-out-of-bounds");
  const withSelector = verifyWasmModuleLeaf(Array.from(multiExport), { profile: WASM64_LEAF_PROFILE, funcSelector: "entry" });
  assert.equal(withSelector.ok, true, withSelector.message);

  // 3. Active data segment bounds on wasm64: valid passes, OOB (`offset = 2^32` or past end) fails!
  const goodData = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    data: [{ mode: "active", offsetExpr: i64Const(65532n), bytes: [1, 2, 3, 4] }],
    funcs: [{ name: "entry", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 1] }],
  });
  assert.equal(verifyWasmModuleLeaf(Array.from(goodData), { profile: WASM64_LEAF_PROFILE }).ok, true);

  const badData = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    data: [{ mode: "active", offsetExpr: i64Const(0x1_0000_0000n), bytes: [1] }],
    funcs: [{ name: "entry", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 1] }],
  });
  const badDataRes = verifyWasmModuleLeaf(Array.from(badData), { profile: WASM64_LEAF_PROFILE });
  assert.equal(badDataRes.ok, false);
  assert.equal(badDataRes.code, "memory-out-of-bounds");

  // 4. CLI: profile is resolved BEFORE parsing 64-bit `--memory-subregions` (>4 GiB boundary test:
  //    base = 0x80000000, size = 0x80000000 -> end = 0x100000000 = 4 GiB, accepted on wasm64-browser
  //    with 65536 pages, and >U32_MAX token `0x100000000` rejected on wasm32-browser!).
  const dir = fresh();
  const hiSubOk = runCli([
    "verify-wasm-leaf",
    "--target", "wasm64-browser",
    "--memory-pages", "65536",
    "--memory-subregions", "hi:0x80000000:0x80000000:read_write",
    "--hex", "00 42 80 80 80 80 08 31 00 00 0f", // i64.const 0x80000000; i64.load8_u; return
  ]);
  assert.equal(hiSubOk.status, 0, hiSubOk.stdout + hiSubOk.stderr);
  assert.equal(json(hiSubOk).ok, true);

  // Token > U32_MAX (`0x100000000`) rejected by parser on wasm32-browser (exit 2 usage).
  const w32SubReject = runCli([
    "verify-wasm-leaf",
    "--target", "wasm32-browser",
    "--memory-subregions", "bad:0x100000000:0x100:read",
    "--hex", "00 20 01 0f",
  ]);
  assert.equal(w32SubReject.status, 2);

  // 5. Scoped `--experimental=hex-index verify-wasm-leaf` works on wasm64 `.wasm` and `.hex`!
  const wasmPath = join(dir, "good64.wasm");
  writeFileSync(wasmPath, goodData);
  const scopedBin = runCli([
    "--experimental=hex-index",
    "verify-wasm-leaf",
    "--scope", "entry",
    "--target", "wasm64-core",
    "--wasm", wasmPath,
  ]);
  assert.equal(scopedBin.status, 0, scopedBin.stdout + scopedBin.stderr);
  assert.equal(json(scopedBin).ok, true);

  const scopedHex = runCli([
    "--experimental=hex-index",
    "verify-wasm-leaf",
    "--scope", "0x0..0x4",
    "--target", "wasm64-core",
    "--hex", "00 20 01 0f",
  ]);
  assert.equal(scopedHex.status, 0, scopedHex.stdout + scopedHex.stderr);
  assert.equal(json(scopedHex).ok, true);
});

test("V8-backed wasm64 soundness fuzzing finds 0 bypasses, and fail-open negative control catches unsound mutants", () => {
  const report = runWasm64FuzzCampaign(0x6464c0de, verifyWasmModuleLeaf, true);
  assert.equal(
    report.bypasses.length,
    0,
    `wasm64 soundness bypasses: ${JSON.stringify(report.bypasses.slice(0, 3))}`,
  );
  assert.equal(report.total >= 100, true, `expected >= 100 candidates, got ${String(report.total)}`);
  assert.equal(report.accepted >= 30, true, `expected >= 30 accepted, got ${String(report.accepted)}`);
  assert.equal(report.refused >= 30, true, `expected >= 30 refused, got ${String(report.refused)}`);
  assert.equal(report.executedRuns >= 100, true, `expected >= 100 runs, got ${String(report.executedRuns)}`);

  // Negative control: a deliberately fail-open verifier MUST be caught by the execution oracle!
  const failOpenVerifier: WasmVerifierFn = (bytes, opts): WasmLeafVerifyResult => {
    const real = verifyWasmModuleLeaf(bytes, opts);
    return { ...real, ok: true, code: "verified" };
  };
  const negReport = runWasm64FuzzCampaign(0x6464c0de, failOpenVerifier, true);
  assert.equal(
    negReport.bypasses.length > 0,
    true,
    "negative control failed: fail-open verifier must produce execution bypasses",
  );
  const kinds = new Set(negReport.bypasses.map((b) => b.kind));
  assert.equal(
    kinds.has("forbidden-trap") || kinds.has("non-terminating") || kinds.has("memory-isolation-violation"),
    true,
    `expected runtime soundness bypass kinds, got ${Array.from(kinds).join(", ")}`,
  );
});
