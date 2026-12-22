/**
 * PR 1 tests for WebAssembly Memory64 (`wasm64`) support:
 *   1. `wasm64-core` and `wasm64-browser` target/profile policies and 64-bit limits validation.
 *   2. Dual decoders (`decode.ts` + `oracle.ts` + `cross-check.ts`): 10-byte u64 LEB128 limits
 *      and `memarg` offsets, split memory/table limits (`table64` refused), and negative fixtures.
 *   3. `validate-wasm` (API and CLI): Memory64 typing for scalar/SIMD/bulk/data ops, V8 parity,
 *      fail-closed unprofiled refusal, and preserved `wasm32` `wasm-invalid-limits` error code.
 *   4. Fail-closed consumer gates across direct APIs and CLI: `verify-wasm-leaf`, interpreter
 *      lowering (`trace`, `fuzz`, `profile`), `prove` (functional + side-channel), hex tools
 *      (`fmt`, `lint`, `lint-offsets`, `offset propose`), `hex-index` (parse + scoped checks),
 *      `verifyProject`, and `create`.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildWasm64CorpusModule } from "../scripts/wasm-third-decoder/corpus.ts";
import { resolveHexIndexTarget } from "../src/experimental/hex-index/parse.ts";
import { emitWasm32ProofVcs, parseAndValidateSpec, verifySideChannelWasm32 } from "../src/experimental/prove/index.ts";
import { PROJECT_SCHEMA } from "../src/project/project.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { proposeWasmOffsets } from "../src/wasm/hex-tools.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM64_BROWSER_MAX_MEMORY_PAGES,
  WASM64_BROWSER_PROFILE,
  WASM64_BROWSER_TARGET,
  WASM64_CORE_TARGET,
  WASM64_LEAF_PROFILE,
  WASM64_SIMD_PROFILE,
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_VERSION,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmModule,
  encodePaddedU32Leb,
  isWasm32Target,
  isWasm64Profile,
  isWasm64Target,
  validateWasmImportForProfile,
  validateWasmMemoryLimits,
  validateWasmModuleBytes,
  validateWasmTargetAndAbi,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { lowerDecodedWasmModule } from "../src/wasm/interp/decode.ts";
import {
  DEFAULT_LIMITS,
  decodeWasmModule as decodeInterpWasmModule,
  limitsFromProfile,
} from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

const wasmGlobal = (globalThis as unknown as { WebAssembly: { validate(bytes: Uint8Array): boolean } }).WebAssembly;

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm64-pr1-"));
}

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function u64leb(lo: number, hi: number): number[] {
  const out: number[] = [];
  let l = lo >>> 0;
  let h = hi >>> 0;
  for (let i = 0; i < 10; i++) {
    let b = l & 0x7f;
    l = ((l >>> 7) | ((h & 0x7f) << 25)) >>> 0;
    h = h >>> 7;
    if (l !== 0 || h !== 0) {
      b |= 0x80;
      out.push(b);
    } else {
      out.push(b);
      break;
    }
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function paddedSec(id: number, payload: readonly number[]): number[] {
  const p = encodePaddedU32Leb(payload.length);
  if (!p.ok) throw new Error(p.message);
  return [id, ...p.bytes, ...payload];
}

function mod(...secs: readonly (readonly number[])[]): number[] {
  const out: number[] = [...WASM_MAGIC, ...WASM_VERSION];
  for (const s of secs) out.push(...s);
  return out;
}

function body(code: readonly number[]): number[] {
  const full = [0x00, ...code, WASM_END_BYTE];
  return [...uleb(full.length), ...full];
}

function json(res: { stdout: string }): Record<string, unknown> {
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

test("wasm64 targets, profiles, and 64-bit memory limit policies enforce portable 4 GiB cap and address-type checks", () => {
  assert.equal(isWasm64Target("wasm64-core"), true);
  assert.equal(isWasm64Target("wasm64-browser"), true);
  assert.equal(isWasm64Target("wasm32-core"), false);
  assert.equal(isWasm32Target("wasm64-core"), false);
  assert.equal(isWasm64Profile(WASM64_LEAF_PROFILE), true);
  assert.equal(isWasm64Profile(WASM64_SIMD_PROFILE), true);
  assert.equal(isWasm64Profile(WASM64_BROWSER_PROFILE), true);
  assert.equal(isWasm64Profile(WASM32_LEAF_PROFILE), false);

  assert.equal(WASM64_CORE_TARGET.arch, "wasm64");
  assert.equal(WASM64_BROWSER_TARGET.arch, "wasm64");
  assert.equal(WASM64_BROWSER_MAX_MEMORY_PAGES, 65536);
  assert.equal(WASM64_BROWSER_PROFILE.memory.maxPages, 65536);
  assert.equal(WASM64_LEAF_PROFILE.memory.maxPages, 1);
  assert.equal(WASM64_SIMD_PROFILE.memory.maxPages, 16);

  assert.equal(validateWasmTargetAndAbi("wasm64-core", "zerolang-wasm64-leaf-v1").ok, true);
  assert.equal(validateWasmTargetAndAbi("wasm64-core", "zerolang-wasm64-simd-v1").ok, true);
  assert.equal(validateWasmTargetAndAbi("wasm64-browser", "zerolang-wasm64-browser-v1").ok, true);
  assert.equal(validateWasmTargetAndAbi("wasm64-core", "zerolang-wasm32-leaf-v1").ok, false);
  assert.equal(validateWasmTargetAndAbi("wasm64-wasi", "zerolang-wasm64-browser-v1").ok, false);

  // Positive memory64 limits checks.
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 1, minHi: 0, maxHi: 0, memory64: true }, WASM64_LEAF_PROFILE).ok, true);
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 65536, minHi: 0, maxHi: 0, memory64: true }, WASM64_BROWSER_PROFILE).ok, true);

  // Negative: wasm32 profile refuses memory64 with legacy wasm-invalid-limits.
  const m64On32 = validateWasmMemoryLimits({ min: 1, max: 1, minHi: 0, maxHi: 0, memory64: true }, WASM32_LEAF_PROFILE);
  assert.equal(m64On32.ok, false);
  if (!m64On32.ok) assert.equal(m64On32.code, "wasm-invalid-limits");

  // Negative: wasm64 profile refuses memory32 with memory-address-type-mismatch.
  const m32On64 = validateWasmMemoryLimits({ min: 1, max: 1, minHi: 0, maxHi: 0, memory64: false }, WASM64_LEAF_PROFILE);
  assert.equal(m32On64.ok, false);
  if (!m32On64.ok) assert.equal(m32On64.code, "memory-address-type-mismatch");

  // Negative: unbounded, min > max across high limb, and > 65,536 ceiling.
  const unb = validateWasmMemoryLimits({ min: 1, max: null, minHi: 0, maxHi: null, memory64: true }, WASM64_BROWSER_PROFILE);
  assert.equal(unb.ok, false);
  if (!unb.ok) assert.equal(unb.code, "memory-unbounded");

  const hiMinGtMax = validateWasmMemoryLimits({ min: 0, max: 100, minHi: 1, maxHi: 0, memory64: true }, WASM64_BROWSER_PROFILE);
  assert.equal(hiMinGtMax.ok, false);
  if (!hiMinGtMax.ok) assert.equal(hiMinGtMax.code, "memory-limit-invalid");

  const overCap = validateWasmMemoryLimits({ min: 1, max: 65537, minHi: 0, maxHi: 0, memory64: true }, WASM64_BROWSER_PROFILE);
  assert.equal(overCap.ok, false);
  if (!overCap.ok) assert.equal(overCap.code, "memory-limit-exceeded");

  // Negative: WASI and host imports refused on wasm64-core and wasm64-browser.
  const wasiImp = { module: "wasi_snapshot_preview1", name: "proc_exit", desc: { kind: "func" as const, typeIndex: 0 } };
  const brCheck = validateWasmImportForProfile(wasiImp, { params: ["i32"], results: [] }, WASM64_BROWSER_PROFILE);
  assert.equal(brCheck.ok, false);
  if (!brCheck.ok) assert.equal(brCheck.code, "wasi-import-disallowed");

  // Runtime cap clamping: limitsFromProfile must not return 4 GiB for wasm64-browser.
  assert.equal(limitsFromProfile(WASM64_BROWSER_PROFILE).maxMemoryBytes, DEFAULT_LIMITS.maxMemoryBytes);
});

test("dual decoders decode and cross-check Memory64 u64 limits, 64-bit memarg offsets, and refuse table64/overflows", () => {
  const corpusMod = buildWasm64CorpusModule();
  assert.equal(wasmGlobal.validate(new Uint8Array(corpusMod)), true);

  // Default decode refuses memory64 fail-closed with legacy wasm-invalid-limits.
  const defDec = decodeWasmModule(corpusMod);
  assert.equal(defDec.ok, false);
  if (!defDec.ok) assert.equal(defDec.code, "wasm-invalid-limits");

  // Explicit memory64: true decodes and cross-checks cleanly against oracle.ts.
  const dec = decodeWasmModule(corpusMod, { memory64: true });
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) return;
  assert.equal(dec.module.memories[0]?.limits.memory64, true);
  assert.equal(dec.module.memories[0]?.limits.min, 1);
  assert.equal(dec.module.memories[0]?.limits.max, 16);
  const loadInsn = dec.module.codes[0]?.insns[1];
  assert.equal(loadInsn?.imm.kind, "memarg");
  if (loadInsn?.imm.kind === "memarg") {
    assert.equal(loadInsn.imm.offset, 0);
    assert.equal(loadInsn.imm.offsetHi, 1); // 0x1_0000_0000
  }
  const xc = crossCheckWasmModule(corpusMod, dec.module, { memory64: true });
  assert.equal(xc.ok, true, xc.ok ? "" : xc.message);

  // Standalone instruction stream with u64::MAX memarg offset and SIMD memarg_lane.
  const maxU64Bytes = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
  const insnBytes = [
    0x29, 0x03, ...maxU64Bytes, // i64.load align=3 offset=0xffffffffffffffff
    0xfd, 0x54, 0x00, ...u64leb(0x12345678, 0x9abcdef0), 0x05, // v128.load8_lane lane=5
  ];
  const insnDec = decodeWasmInstructions(insnBytes, { memory64: true, simd: true });
  assert.equal(insnDec.ok, true, insnDec.ok ? "" : insnDec.message);
  if (insnDec.ok) {
    assert.equal(insnDec.insns.length, 2);
    const i0 = insnDec.insns[0]!;
    assert.equal(i0.imm.kind, "memarg");
    if (i0.imm.kind === "memarg") {
      assert.equal(i0.imm.offset, 0xffffffff);
      assert.equal(i0.imm.offsetHi, 0xffffffff);
    }
    const i1 = insnDec.insns[1]!;
    assert.equal(i1.imm.kind, "memarg_lane");
    if (i1.imm.kind === "memarg_lane") {
      assert.equal(i1.imm.offset, 0x12345678);
      assert.equal(i1.imm.offsetHi, 0x9abcdef0);
      assert.equal(i1.imm.lane, 5);
    }
    const ixc = crossCheckWasmInstructions(insnBytes, insnDec.insns, { memory64: true, simd: true });
    assert.equal(ixc.ok, true, ixc.ok ? "" : ixc.message);
  }

  // Negative: u64 LEB128 10th byte > 0x01 -> leb128-overflow.
  const badOffInsn = [0x29, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
  const badOffRes = decodeWasmInstructions(badOffInsn, { memory64: true });
  assert.equal(badOffRes.ok, false);
  if (!badOffRes.ok) assert.equal(badOffRes.code, "leb128-overflow");
  assert.equal(crossCheckWasmInstructions(badOffInsn, undefined, { memory64: true }).ok, false);

  // Negative: table64 (flags 0x04 / 0x05) refused on defined and imported tables even with memory64: true.
  const table64Def = mod(sec(4, [0x01, 0x70, 0x05, 0x01, 0x02]));
  const t64DefRes = decodeWasmModule(table64Def, { memory64: true });
  assert.equal(t64DefRes.ok, false);
  if (!t64DefRes.ok) assert.equal(t64DefRes.code, "wasm-invalid-limits");
  assert.equal(crossCheckWasmModule(table64Def, undefined, { memory64: true }).ok, false);

  const table64Imp = mod(sec(2, [0x01, 0x01, 0x6d, 0x01, 0x74, 0x01, 0x70, 0x04, 0x01]));
  const t64ImpRes = decodeWasmModule(table64Imp, { memory64: true });
  assert.equal(t64ImpRes.ok, false);
  if (!t64ImpRes.ok) assert.equal(t64ImpRes.code, "wasm-invalid-limits");

  // Negative: shared memory64 (0x07) refused even with memory64: true.
  const shared64 = mod(sec(5, [0x01, 0x07, 0x01, 0x02]));
  const shRes = decodeWasmModule(shared64, { memory64: true });
  assert.equal(shRes.ok, false);
  if (!shRes.ok) assert.equal(shRes.code, "wasm-invalid-limits");

  // Negative: memory32 keeps stricter 5-byte u32 memarg offset rule (6-byte padded zero refused).
  const mem32PaddedZero = mod(
    sec(1, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x20, 0x00, 0x28, 0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00])]),
  );
  const m32PadRes = decodeWasmModule(mem32PaddedZero, { memory64: true });
  assert.equal(m32PadRes.ok, false);
  if (!m32PadRes.ok) assert.equal(m32PadRes.code, "leb128-overflow");
});

test("validate-wasm validates Memory64 scalar, SIMD, bulk, and data typing in agreement with V8 and fails closed unprofiled", () => {
  // Valid wasm64-browser module with max=65536 (4 GiB), scalar + SIMD + memory.fill/copy/init + active i64 data.
  const full64 = mod(
    paddedSec(1, [
      0x04,
      0x60, 0x01, 0x7e, 0x01, 0x7e,             // (i64) -> (i64)
      0x60, 0x03, 0x7e, 0x7f, 0x7e, 0x00,       // (i64, i32, i64) -> ()  memory.fill
      0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00,       // (i64, i64, i64) -> ()  memory.copy
      0x60, 0x03, 0x7e, 0x7f, 0x7f, 0x00,       // (i64, i32, i32) -> ()  memory.init
    ]),
    paddedSec(3, [0x04, 0x00, 0x01, 0x02, 0x03]),
    paddedSec(5, [0x01, 0x05, 0x01, ...u64leb(65536, 0)]),
    paddedSec(12, [0x02]),
    paddedSec(10, [
      0x04,
      // func 0: i64.load + v128.load + v128.store8_lane + memory.size
      ...(() => {
        const b = [
          0x00,
          0x20, 0x00, 0x29, 0x03, ...u64leb(0, 1), 0x1a,
          0x20, 0x00, 0xfd, 0x00, 0x04, 0x00,
          0x20, 0x00, 0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x58, 0x00, 0x00, 0x00,
          0x1a,
          0x3f, 0x00,
          WASM_END_BYTE,
        ];
        const p = encodePaddedU32Leb(b.length);
        if (!p.ok) throw new Error(p.message);
        return [...p.bytes, ...b];
      })(),
      ...(() => {
        const b = [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0b, 0x00, WASM_END_BYTE];
        const p = encodePaddedU32Leb(b.length);
        if (!p.ok) throw new Error(p.message);
        return [...p.bytes, ...b];
      })(),
      ...(() => {
        const b = [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x00, 0x00, WASM_END_BYTE];
        const p = encodePaddedU32Leb(b.length);
        if (!p.ok) throw new Error(p.message);
        return [...p.bytes, ...b];
      })(),
      ...(() => {
        const b = [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x08, 0x00, 0x00, WASM_END_BYTE];
        const p = encodePaddedU32Leb(b.length);
        if (!p.ok) throw new Error(p.message);
        return [...p.bytes, ...b];
      })(),
    ]),
    paddedSec(11, [
      0x02,
      0x01, 0x02, 0x41, 0x42,                       // passive data 0
      0x00, 0x42, 0x10, WASM_END_BYTE, 0x01, 0x43,  // active data 1 at i64.const 16
    ]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(full64)), true);

  const okBrowser = validateWasmModuleBytes(full64, { profile: WASM64_BROWSER_PROFILE, requirePadded: true });
  assert.equal(okBrowser.ok, true, okBrowser.message);
  assert.equal(okBrowser.facts?.allPaddedSizes, true);
  assert.equal(okBrowser.facts?.usesSimd, true);

  // CLI: validate-wasm with explicit --target wasm64-browser succeeds; unprofiled & wasm32-browser fail with wasm-invalid-limits.
  const dir = fresh();
  const wasmPath = join(dir, "full64.wasm");
  writeFileSync(wasmPath, Buffer.from(full64));

  const cliOk = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm64-browser", "--require-padded"]);
  assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
  assert.equal(json(cliOk).code, "valid");

  const cliUnprof = runCli(["validate-wasm", "--wasm", wasmPath]);
  assert.equal(cliUnprof.status, 1);
  assert.equal(json(cliUnprof).code, "wasm-invalid-limits");

  const cliWasm32 = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-browser"]);
  assert.equal(cliWasm32.status, 1);
  assert.equal(json(cliWasm32).code, "wasm-invalid-limits");

  // Negative: memory32 module under --target wasm64-core -> memory-address-type-mismatch.
  const mem32Mod = mod(sec(5, [0x01, 0x01, 0x01, 0x01]));
  const m32Path = join(dir, "m32.wasm");
  writeFileSync(m32Path, Buffer.from(mem32Mod));
  const cliMismatch = runCli(["validate-wasm", "--wasm", m32Path, "--target", "wasm64-core"]);
  assert.equal(cliMismatch.status, 1);
  assert.equal(json(cliMismatch).code, "memory-address-type-mismatch");

  // Negative: i32 address on memory64 load -> wasm-type-mismatch (matches V8 false).
  const badAddr = mod(
    sec(1, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7e]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x20, 0x00, 0x29, 0x00, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badAddr)), false);
  assert.equal(validateWasmModuleBytes(badAddr, { profile: WASM64_LEAF_PROFILE }).code, "wasm-type-mismatch");

  // Negative: memory.fill with [i64, i64, i64] -> wasm-type-mismatch (matches V8 false).
  const badFill = mod(
    sec(1, [0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0b, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badFill)), false);
  assert.equal(validateWasmModuleBytes(badFill, { profile: WASM64_LEAF_PROFILE }).code, "wasm-type-mismatch");

  // Negative: memory.init with [i64, i64, i64] -> wasm-type-mismatch (matches V8 false).
  const badInit = mod(
    sec(1, [0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, 0x01, 0x01]),
    sec(12, [0x01]),
    sec(10, [0x01, ...body([0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x08, 0x00, 0x00])]),
    sec(11, [0x01, 0x01, 0x01, 0x41]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badInit)), false);
  assert.equal(validateWasmModuleBytes(badInit, { profile: WASM64_LEAF_PROFILE }).code, "wasm-type-mismatch");

  // Negative: active data segment with i32.const offset on memory64 -> wasm-type-mismatch.
  const badData = mod(
    sec(5, [0x01, 0x05, 0x01, 0x01]),
    sec(11, [0x01, 0x00, 0x41, 0x00, WASM_END_BYTE, 0x01, 0x41]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badData)), false);
  assert.equal(validateWasmModuleBytes(badData, { profile: WASM64_LEAF_PROFILE }).code, "wasm-type-mismatch");

  // Negative: memory.grow refused on wasm64 profiles, but typed as (i64)->(i64) when unprofiled with memory64: true.
  const grow64 = mod(
    sec(1, [0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, 0x01, 0x02]),
    sec(10, [0x01, ...body([0x20, 0x00, 0x40, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(grow64)), true);
  assert.equal(validateWasmModuleBytes(grow64, { profile: WASM64_BROWSER_PROFILE }).code, "memory-grow-disallowed");
  assert.equal(validateWasmModuleBytes(grow64, { memory64: true }).ok, true);

  // Spec cap 2^48 pages accepted unprofiled with memory64: true; 2^48 + 1 rejected without overflow.
  const atSpecCap = mod(sec(5, [0x01, 0x05, 0x01, ...u64leb(0, 0x10000)]));
  const pastSpecCap = mod(sec(5, [0x01, 0x05, 0x01, ...u64leb(1, 0x10000)]));
  assert.equal(validateWasmModuleBytes(atSpecCap, { memory64: true }).ok, true);
  assert.equal(validateWasmModuleBytes(pastSpecCap, { memory64: true }).code, "memory-limit-invalid");
  assert.equal(validateWasmModuleBytes(atSpecCap, { profile: WASM64_BROWSER_PROFILE }).code, "memory-limit-exceeded");

  // SIMD disallowed on wasm64 leaf profile.
  const simd64 = mod(
    sec(1, [0x01, 0x60, 0x01, 0x7e, 0x01, 0x7b]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x20, 0x00, 0xfd, 0x00, 0x00, 0x00])]),
  );
  assert.equal(validateWasmModuleBytes(simd64, { profile: WASM64_LEAF_PROFILE }).code, "simd-disallowed");
  assert.equal(validateWasmModuleBytes(simd64, { profile: WASM64_SIMD_PROFILE }).ok, true);
});

test("PR 1 fail-closed gates refuse wasm64 across every unimplemented consumer (direct APIs and CLI)", () => {
  const dir = fresh();
  const m64 = buildWasm64CorpusModule();
  const wasmPath = join(dir, "m64.wasm");
  writeFileSync(wasmPath, Buffer.from(m64));
  const hexPath = join(dir, "m64.hex");
  writeFileSync(hexPath, "0000: 00 20 01 0f ; starter\n", "utf8");

  // 1. Static verifier direct APIs + CLI.
  const leafRes = verifyWasmLeaf([0x00, 0x20, 0x01, 0x0f], { profile: WASM64_LEAF_PROFILE });
  assert.equal(leafRes.ok, false);
  assert.equal(leafRes.code, "target-not-implemented");

  const modRes = verifyWasmModuleLeaf(m64, { profile: WASM64_SIMD_PROFILE });
  assert.equal(modRes.ok, false);
  assert.equal(modRes.code, "target-not-implemented");

  const cliVerify = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm64-core"]);
  assert.equal(cliVerify.status, 1);
  assert.equal(json(cliVerify).code, "target-not-implemented");

  // 2. Interpreter lowering direct APIs (even with pre-decoded memory64 module) + trace/fuzz/profile CLI.
  const preDec = decodeWasmModule(m64, { memory64: true });
  assert.equal(preDec.ok, true);
  if (preDec.ok) {
    const lowered = lowerDecodedWasmModule(preDec.module, new Uint8Array(m64));
    assert.equal(lowered.ok, false);
  }
  assert.equal(decodeInterpWasmModule(new Uint8Array(m64)).ok, false);
  assert.equal(runCli(["trace", "--wasm", wasmPath, "--invoke", "load64"]).status, 1);
  assert.equal(runCli(["fuzz", "--wasm", wasmPath, "--iterations", "1"]).status, 1);
  assert.equal(runCli(["profile", "--wasm", wasmPath, "--invoke", "load64"]).status, 1);

  // 3. Prover direct APIs (functional + side-channel) + CLI.
  const specParsed = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "p" } }],
      secrets: {
        params: [{ name: "p", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        outputs: [],
        erase: { memory: [] },
      },
    }),
    null,
  );
  assert.equal(specParsed.ok, true, specParsed.ok ? "" : specParsed.message);
  if (specParsed.ok) {
    const vcRes = emitWasm32ProofVcs(m64, "load64", specParsed.spec, null);
    assert.equal(vcRes.ok, false);
    const scRes = verifySideChannelWasm32(m64, "load64", specParsed.spec, null);
    assert.equal(scRes.ok, false);
  }
  assert.equal(
    runCli(["--experimental=prove", "prove", "--target", "wasm64", "--wasm", wasmPath, "--func", "load64", "--spec", hexPath]).status,
    2,
  );

  // 4. Hex tools direct API + CLI (`fmt`, `lint`, `lint-offsets`, `offset propose`).
  const propApi = proposeWasmOffsets([0x01, 0x0b], 0, [0x01], [0x01, 0x01], "wasm64-core");
  assert.equal(propApi.ok, false);
  if (!propApi.ok) assert.equal(propApi.code, "target-not-implemented");

  for (const args of [
    ["fmt", "--target", "wasm64-core", "--file", hexPath, "--check"],
    ["lint", "--target", "wasm64-core", "--file", hexPath],
    ["lint-offsets", "--target", "wasm64-core", "--file", hexPath],
    ["offset", "propose", "--target", "wasm64-core", "--file", hexPath, "--at", "0", "--expected", "00", "--new", "00"],
  ]) {
    const r = runCli(args);
    assert.equal(r.status, 1, args.join(" "));
    assert.equal(json(r).code, "target-not-implemented", args.join(" "));
  }

  // 5. hex-index target resolution + scoped checks.
  assert.equal(resolveHexIndexTarget("wasm64-core"), null);
  assert.equal(resolveHexIndexTarget("wasm64-browser"), null);
  for (const args of [
    ["--experimental=hex-index", "lint", "--scope", "lines:1-1", "--target", "wasm64-core", "--file", hexPath],
    ["--experimental=hex-index", "lint-offsets", "--scope", "lines:1-1", "--target", "wasm64-core", "--file", hexPath],
    ["--experimental=hex-index", "verify-wasm-leaf", "--scope", "0x0..0x4", "--target", "wasm64-core", "--wasm", wasmPath],
    ["--experimental=hex-index", "validate-wasm", "--scope", "0x0..0x4", "--target", "wasm64-browser", "--wasm", wasmPath],
  ]) {
    const r = runCli(args);
    assert.equal(r.status, 1, args.join(" "));
    assert.equal(json(r).code, "target-not-implemented", args.join(" "));
  }

  // 6. Project verify direct API + `zero create --target wasm64-*` CLI.
  const projDir = join(dir, "proj64");
  const projCreate = runCli([
    "create",
    projDir,
    "--range",
    "fn0:0:16",
    "--leaf",
    "00 20 01 0f",
    "--target",
    "wasm64-core",
  ]);
  assert.equal(projCreate.status, 1, projCreate.stdout + projCreate.stderr);
  assert.equal(json(projCreate).code, "target-not-implemented");

  const fakeProjDir = join(dir, "hand-proj64");
  // Build minimal valid hand-authored wasm64 project.json so loadProject succeeds and verifyProject refuses fail-closed.
  mkdirSync(join(fakeProjDir, "tests"), { recursive: true });
  writeFileSync(join(fakeProjDir, "intent.md"), "# Intent\n", "utf8");
  writeFileSync(join(fakeProjDir, "tests", "public.json"), '{"cases":[]}\n', "utf8");
  writeFileSync(join(fakeProjDir, "app"), Buffer.from(m64));
  writeFileSync(
    join(fakeProjDir, "project.json"),
    JSON.stringify({
      schema: PROJECT_SCHEMA,
      target: "wasm64-core",
      abi: "zerolang-wasm64-leaf-v1",
      ranges: [{ range_id: "fn0", file_offset: 0, capacity: 16, used_length: 0, allowed_edges: [] }],
    }),
    "utf8",
  );
  const pv = verifyProject({ projectDir: fakeProjDir, verifierVersion: "test" });
  assert.equal(pv.ok, false);
  assert.equal(pv.code, "target-not-implemented", pv.message);
});
