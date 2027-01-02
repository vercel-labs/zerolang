/**
 * Tests for WebAssembly 3.0 Multi-Memory decoding, dual-decoder cross-checking,
 * per-memory validation (with V8 parity), per-memory bounds/pointer/subregion/grow/callback
 * verification, and AST-based closed-world read-only memory `#1` (`rodata-memory.ts`) proofs.
 *
 * Runs under both Node (`pnpm run test:node`) and the `scriptc --strict` binary (`ZERO_BIN=dist/zero`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  EMPTY_WASM_FEATURES,
  WASM32_BROWSER_PROFILE,
  WASM32_BROWSER_THREADS_PROFILE,
  WASM32_KERNEL_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM32_WASI_PROFILE,
  WASM64_SIMD_PROFILE,
  WASM_DEFAULT_MAX_MEMORIES,
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_VERSION,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmModule,
  parseBrowserHostImportsJson,
  validateWasmModuleBytes,
  verifyDecodedWasmReadOnlyMemory1,
  verifyWasmModuleLeaf,
  verifyWasmReadOnlyMemory1,
  type WasmStructBoundsSpec,
} from "../src/wasm/index.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { verifyWasmThreadsOwnership } from "../src/wasm/ownership.ts";
import { buildWasmModuleCacheKey } from "../src/wasm/wasm-cache.ts";
import { decodeWasmModule as decodeInterpWasmModule } from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

const wasmGlobal = (globalThis as unknown as {
  WebAssembly: { validate(bytes: Uint8Array): boolean };
}).WebAssembly;

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n = n >>> 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function sleb(v: number): number[] {
  const out: number[] = [];
  let n = v | 0;
  while (true) {
    let b = n & 0x7f;
    n >>= 7;
    const signBit = (b & 0x40) !== 0;
    if ((n === 0 && !signBit) || (n === -1 && signBit)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function utf8(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  return [...uleb(b.length), ...b];
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function body(insns: readonly number[], locals: readonly number[] = [0x00]): number[] {
  const content = [...locals, ...insns, WASM_END_BYTE];
  return [...uleb(content.length), ...content];
}

function mod(...sections: readonly number[][]): number[] {
  return [...WASM_MAGIC, ...WASM_VERSION, ...sections.flat()];
}

test("multi-memory decode and oracle cross-check cover memarg bit 6, bulk ops, atomics, mixed 64/32, and fail closed on invalid flags", () => {
  // Positive standalone instructions covering scalar, SIMD, SIMD lane, atomic, size/grow/copy/fill/init.
  const positiveCases: readonly { name: string; bytes: number[]; threads?: boolean; memIdxCheck: (imm: unknown) => void }[] = [
    {
      name: "i32.load explicit mem=0 (0x42 0x00 0x04)",
      bytes: [0x28, 0x42, 0x00, 0x04],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "memarg", align: 2, offset: 4, offsetHi: 0, memIdx: 0 }),
    },
    {
      name: "i32.load mem=1 align=2 offset=16",
      bytes: [0x28, 0x42, 0x01, 0x10],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "memarg", align: 2, offset: 16, offsetHi: 0, memIdx: 1 }),
    },
    {
      name: "v128.load mem=2 align=4 offset=32",
      bytes: [0xfd, 0x00, 0x44, 0x02, 0x20],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "memarg", align: 4, offset: 32, offsetHi: 0, memIdx: 2 }),
    },
    {
      name: "v128.store32_lane mem=1 align=2 offset=8 lane=3",
      bytes: [0xfd, 0x5a, 0x42, 0x01, 0x08, 0x03],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "memarg_lane", align: 2, offset: 8, offsetHi: 0, lane: 3, memIdx: 1 }),
    },
    {
      name: "i32.atomic.load mem=1 align=2 offset=4",
      bytes: [0xfe, 0x10, 0x42, 0x01, 0x04],
      threads: true,
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "memarg", align: 2, offset: 4, offsetHi: 0, memIdx: 1 }),
    },
    {
      name: "memory.size 1",
      bytes: [0x3f, 0x01],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "mem_zero", memIdx: 1 }),
    },
    {
      name: "memory.grow 2",
      bytes: [0x40, 0x02],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "mem_zero", memIdx: 2 }),
    },
    {
      name: "memory.copy dst=0 src=1",
      bytes: [0xfc, 0x0a, 0x00, 0x01],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "mem_copy", dstMemIdx: 0, srcMemIdx: 1 }),
    },
    {
      name: "memory.fill mem=1",
      bytes: [0xfc, 0x0b, 0x01],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "mem_zero", memIdx: 1 }),
    },
    {
      name: "memory.init data=0 mem=1",
      bytes: [0xfc, 0x08, 0x00, 0x01],
      memIdxCheck: (imm) => assert.deepEqual(imm, { kind: "mem_init", dataIndex: 0, memIdx: 1 }),
    },
  ];

  for (const tc of positiveCases) {
    const opts = { threads: tc.threads === true };
    const dec = decodeWasmInstructions(tc.bytes, opts);
    assert.equal(dec.ok, true, `${tc.name}: primary decode failed`);
    if (dec.ok) {
      assert.equal(dec.insns.length, 1);
      tc.memIdxCheck(dec.insns[0]!.imm);
    }
    const xc = crossCheckWasmInstructions(tc.bytes, undefined, opts);
    assert.equal(xc.ok, true, `${tc.name}: cross-check failed: ${xc.ok ? "" : xc.message}`);
  }

  // Positive: mixed memory64 (mem0 = i64) + memory32 (mem1 = i32) module decodes per-memory offset widths.
  const mixedMod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [
      0x01,
      ...body([
        // i64.load mem=0 align=3 offset=0x1_0000_0000 (u64 LEB128: 80 80 80 80 10)
        0x42, 0x00, 0x29, 0x03, 0x80, 0x80, 0x80, 0x80, 0x10, 0x1a,
        // i32.load mem=1 align=2 offset=16 (u32 LEB128: 10)
        0x41, 0x00, 0x28, 0x42, 0x01, 0x10,
      ]),
    ]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(mixedMod)), true, "V8 must accept mixed 64/32 multi-memory module");
  const decMixed = decodeWasmModule(mixedMod, { memory64: true });
  assert.equal(decMixed.ok, true, decMixed.ok ? "" : decMixed.message);
  if (decMixed.ok) {
    const insns = decMixed.module.codes[0]!.insns;
    assert.deepEqual(insns[1]!.imm, { kind: "memarg", align: 3, offset: 0, offsetHi: 1, memIdx: 0 });
    assert.deepEqual(insns[4]!.imm, { kind: "memarg", align: 2, offset: 16, offsetHi: 0, memIdx: 1 });
  }
  const xcMixed = crossCheckWasmModule(mixedMod, undefined, { memory64: true });
  assert.equal(xcMixed.ok, true, xcMixed.ok ? "" : xcMixed.message);

  // Negative: align >= 128 (`0x80 0x01`) and truncated `0x40` memarg fail closed in BOTH decoders with zero disagreement.
  for (const bad of [
    { name: "align=128 (0x80 0x01)", bytes: [0x28, 0x80, 0x01, 0x00, 0x00], code: "wasm-invalid-memarg" },
    { name: "align=192 (0xc0 0x01)", bytes: [0x28, 0xc0, 0x01, 0x00, 0x00], code: "wasm-invalid-memarg" },
    { name: "truncated memarg after 0x40", bytes: [0x28, 0x42], code: "leb128-truncated" },
    { name: "truncated memarg missing offset", bytes: [0x28, 0x42, 0x01], code: "leb128-truncated" },
  ]) {
    const d = decodeWasmInstructions(bad.bytes);
    assert.equal(d.ok, false, `${bad.name}: primary must fail`);
    if (!d.ok) assert.equal(d.code, bad.code, `${bad.name}: code`);
    const x = crossCheckWasmInstructions(bad.bytes);
    assert.equal(x.ok, false, `${bad.name}: cross-check must fail`);
    if (!x.ok) assert.equal(x.disagreements.length, 0, `${bad.name}: must not disagree`);
  }
});

test("validateWasmModuleBytes matches V8 on multi-memory typing, mixed 64/32 copy, active data, and enforces maxMemories", () => {
  // Positive: mixed 64/32 memory.copy dst=0(i64) src=1(i32) n=i32 + active data segment targeting mem1.
  const validMixedCopy = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x42, 0x00, 0x41, 0x00, 0x41, 0x04, 0xfc, 0x0a, 0x00, 0x01])]),
    sec(11, [0x01, 0x02, 0x01, 0x41, 0x00, WASM_END_BYTE, 0x02, 0xaa, 0xbb]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(validMixedCopy)), true);
  const vOk = validateWasmModuleBytes(validMixedCopy, { memory64: true });
  assert.equal(vOk.ok, true, vOk.message);

  // Negative: mixed 64/32 memory.copy with n=i64 MUST fail wasm-type-mismatch (matches V8 false).
  const badMixedCopy = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x42, 0x00, 0x41, 0x00, 0x42, 0x04, 0xfc, 0x0a, 0x00, 0x01])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badMixedCopy)), false);
  assert.equal(validateWasmModuleBytes(badMixedCopy, { memory64: true }).code, "wasm-type-mismatch");

  // Negative: active data segment targeting 32-bit mem1 with i64.const offset MUST fail wasm-type-mismatch.
  const badActiveDataType = mod(
    sec(5, [0x02, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(11, [0x01, 0x02, 0x01, 0x42, 0x00, WASM_END_BYTE, 0x01, 0xaa]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badActiveDataType)), false);
  assert.equal(validateWasmModuleBytes(badActiveDataType, { memory64: true }).code, "wasm-type-mismatch");

  // Negative: out-of-range memIdx=2 on a 2-memory module MUST fail wasm-unknown-memory.
  const oobMemIdx = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x28, 0x42, 0x02, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(oobMemIdx)), false);
  assert.equal(validateWasmModuleBytes(oobMemIdx, { profile: WASM32_LEAF_PROFILE }).code, "wasm-unknown-memory");

  // Positive: threads browser profile (requireShared=true on mem0) admits shared mem0 + non-shared mem1.
  const threadsWithRoMem1 = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x28, 0x42, 0x01, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(threadsWithRoMem1)), true);
  assert.equal(validateWasmModuleBytes(threadsWithRoMem1, { profile: WASM32_BROWSER_THREADS_PROFILE }).ok, true);

  // Negative: non-shared mem0 on requireShared profile STILL fails closed (`shared-memory-required`).
  const nonSharedMem0 = mod(
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x03, 0x01, 0x01]),
  );
  assert.equal(validateWasmModuleBytes(nonSharedMem0, { profile: WASM32_BROWSER_THREADS_PROFILE }).code, "shared-memory-required");

  // Negative: exceeding profile.memory.maxMemories (17 memories > 16) fails closed (`memory-multiple-disallowed`).
  const tooManyMemsPayload: number[] = [WASM_DEFAULT_MAX_MEMORIES + 1];
  for (let i = 0; i <= WASM_DEFAULT_MAX_MEMORIES; i++) {
    tooManyMemsPayload.push(0x01, 0x01, 0x01);
  }
  const tooManyMems = mod(sec(5, tooManyMemsPayload));
  assert.equal(validateWasmModuleBytes(tooManyMems, { profile: WASM32_SIMD_PROFILE }).code, "memory-multiple-disallowed");
  assert.equal(verifyWasmModuleLeaf(tooManyMems, { profile: WASM32_SIMD_PROFILE }).code, "memory-multiple-disallowed");
});

test("verifyWasmModuleLeaf enforces per-memory bounds, prevents cross-memory pointer confusion, and tracks per-memory subregions, grow, and callbacks", () => {
  // 1. Per-memory bounds: mem0 = 1 page (65536 B), mem1 = 2 pages (131072 B).
  //    Loading offset 70000 from mem1 succeeds; loading 70000 from mem0 fails; memory.copy mem1[70000..70016] -> mem0[0..16] succeeds!
  const perMemBoundsOk = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02]),
    sec(7, [0x01, ...utf8("run"), 0x00, 0x00]),
    sec(10, [
      0x01,
      ...body([
        // memory.copy dst=0(0), src=1(70000), n=16
        0x41, 0x00, 0x41, ...sleb(70000), 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01,
        // v128.load mem=1 align=4 offset=70000; v128.store mem=0 align=4 offset=16
        0x41, 0x00, 0x41, ...sleb(70000), 0xfd, 0x00, 0x44, 0x01, 0x00, 0xfd, 0x0b, 0x04, 0x10,
        // memory.size 1 (exact const 2) + i32.load mem=1 at 70000
        0x3f, 0x01, 0x41, ...sleb(70000), 0x28, 0x42, 0x01, 0x00, 0x6a,
      ]),
    ]),
  );
  const rOk = verifyWasmModuleLeaf(perMemBoundsOk, { profile: WASM32_SIMD_PROFILE });
  assert.equal(rOk.ok, true, rOk.message);

  // Negative: memory.copy dst=0 src=1 with src OOB on mem1 (131064 + 16 > 131072) fails!
  const copySrcOob = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, ...sleb(131064), 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01])]),
  );
  assert.equal(verifyWasmModuleLeaf(copySrcOob, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative: memory.copy dst=0 src=1 with dst OOB on mem0 (65528 + 16 > 65536) fails!
  const copyDstOob = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02]),
    sec(10, [0x01, ...body([0x41, ...sleb(65528), 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01])]),
  );
  assert.equal(verifyWasmModuleLeaf(copyDstOob, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // 2. Negative (cross-memory pointer confusion): mem0 leaf ABI `(ptr, len)` pointer MUST NOT verify on mem1!
  const crossMemAbiPtr = mod(
    sec(1, [0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]), // (ptr, len) -> i32
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, ...utf8("f"), 0x00, 0x00]),
    sec(10, [
      0x01,
      ...body([
        // if len < 4 return 0
        0x20, 0x01, 0x41, 0x04, 0x49, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        // i32.load mem=1 from local.get 0 (mem0 ptr!) -> MUST FAIL CLOSED!
        0x20, 0x00, 0x28, 0x42, 0x01, 0x00,
      ]),
    ]),
  );
  const crossPtrRes = verifyWasmModuleLeaf(crossMemAbiPtr, {
    profile: WASM32_SIMD_PROFILE,
    assumeLeafAbi: true,
  });
  assert.equal(crossPtrRes.ok, false, "mem0 (ptr, len) ABI pointer must not verify accesses on mem1");
  assert.equal(crossPtrRes.code, "memory-out-of-bounds");

  // 3. Per-memory sub-regions: sub-region on mem0 refuses undeclared write to mem1; explicit memIdx: 1 sub-region allows it.
  const writeMem1Mod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x07, 0x36, 0x42, 0x01, 0x00])]),
  );
  const subRefused = verifyWasmModuleLeaf(writeMem1Mod, {
    profile: WASM32_SIMD_PROFILE,
    memorySubRegions: [{ name: "m0", base: 0, size: 64, access: "read_write" }],
  });
  assert.equal(subRefused.ok, false, "write to mem1 outside declared mem0 subregions must fail");
  assert.equal(subRefused.code, "memory-region-violation");

  const subAllowed = verifyWasmModuleLeaf(writeMem1Mod, {
    profile: WASM32_SIMD_PROFILE,
    memorySubRegions: [
      { name: "m0", base: 0, size: 64, access: "read_write", memIdx: 0 },
      { name: "m1", base: 0, size: 64, access: "read_write", memIdx: 1 },
    ],
  });
  assert.equal(subAllowed.ok, true, subAllowed.message);

  // 4. Per-memory memory.grow accounting: mem0 [1..2] (room 1), mem1 [1..3] (room 2).
  //    Growing mem0 by 1 + mem1 by 2 succeeds; growing mem1 by 3 fails; start(mem1+2) + entry(mem1+1) fails!
  const growBothOk = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x03]),
    sec(7, [0x01, ...utf8("g"), 0x00, 0x00]),
    sec(10, [0x01, ...body([0x41, 0x01, 0x40, 0x00, 0x1a, 0x41, 0x02, 0x40, 0x01, 0x1a])]),
  );
  assert.equal(
    verifyWasmModuleLeaf(growBothOk, { profile: WASM32_WASI_PROFILE }).ok,
    true,
    "independent per-memory grow within each memory's room must pass",
  );

  const growMem1Over = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x03]),
    sec(7, [0x01, ...utf8("g"), 0x00, 0x00]),
    sec(10, [0x01, ...body([0x41, 0x03, 0x40, 0x01, 0x1a])]),
  );
  assert.equal(verifyWasmModuleLeaf(growMem1Over, { profile: WASM32_WASI_PROFILE }).code, "memory-grow-unbounded");

  const startPlusEntryMem1Over = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x02, 0x00, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x03]),
    sec(7, [0x01, ...utf8("entry"), 0x00, 0x01]),
    sec(8, [0x00]),
    sec(10, [
      0x02,
      ...body([0x41, 0x02, 0x40, 0x01, 0x1a]), // start grows mem1 by 2
      ...body([0x41, 0x01, 0x40, 0x01, 0x1a]), // entry grows mem1 by 1 (2+1 > 2!)
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(startPlusEntryMem1Over, { profile: WASM32_WASI_PROFILE }).code,
    "memory-grow-unbounded",
  );

  // 5. Browser host import callback targeting memIdx=1 via `declared_spans[].mem_idx`.
  const hostManifest = parseBrowserHostImportsJson(
    JSON.stringify({
      schema: "zerolang-wasm-host-imports-v1",
      imports: [
        {
          module: "env",
          name: "read_tbl",
          params: ["i32", "i32"],
          results: ["i32"],
          memory_effect: "read_declared",
          global_effect: "none",
          table_effect: "none",
          reentry: "none",
          declared_spans: [{ ptr_param: 0, len_param: 1, access: "read", mem_idx: 1 }],
        },
      ],
    }),
    false,
  );
  assert.equal(hostManifest.ok, true, hostManifest.ok ? "" : hostManifest.message);
  if (hostManifest.ok) {
    const makeHostMod = (ptr: number, len: number): number[] =>
      mod(
        sec(1, [0x02, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f]),
        sec(2, [0x01, ...utf8("env"), ...utf8("read_tbl"), 0x00, 0x00]),
        sec(3, [0x01, 0x01]),
        sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02]), // mem0=1p, mem1=2p
        sec(7, [0x01, ...utf8("call_cb"), 0x00, 0x01]),
        sec(10, [0x01, ...body([0x41, ...sleb(ptr), 0x41, ...sleb(len), 0x10, 0x00])]),
      );
    // 70000+16 fits in mem1 (131072 B) even though it exceeds mem0 (65536 B)!
    const cbOk = verifyWasmModuleLeaf(makeHostMod(70000, 16), {
      profile: WASM32_BROWSER_PROFILE,
      hostImports: hostManifest.imports,
    });
    assert.equal(cbOk.ok, true, cbOk.message);

    // 131070+16 exceeds mem1 (131072 B) -> refused!
    const cbOob = verifyWasmModuleLeaf(makeHostMod(131070, 16), {
      profile: WASM32_BROWSER_PROFILE,
      hostImports: hostManifest.imports,
    });
    assert.equal(cbOob.ok, false);
    assert.equal(cbOob.code, "memory-out-of-bounds");
  }
});

test("AST-based rodata-memory proves SIMD + multi-memory modules end-to-end and refuses every local, callee, bulk, atomic, and host write vector", () => {
  // Positive 1 (end-to-end!): SIMD module reading LUT from mem1 (`v128.load` + `v128.const` + `i32x4.add` + `i8x16.swizzle`)
  // + `memory.copy dst=0 src=1` + active data segment initializing mem1 verified with `requireReadOnlyMemory1: true`!
  const simdRoDataMod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x04]), // mem0 [1..1], mem1 [2..4]
    sec(7, [0x02, ...utf8("lut_simd"), 0x00, 0x00, ...utf8("memory"), 0x02, 0x00]),
    sec(10, [
      0x01,
      ...body([
        // memory.copy dst=0, src=1 (0, 0, 16)
        0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01,
        // v128.load mem=1 at 0 + v128.const + i32x4.add + i8x16.swizzle -> v128.store mem=0 at 16
        0x41, 0x10, // dst addr on mem0
        0x41, 0x00, 0xfd, 0x00, 0x44, 0x01, 0x00, // v128.load mem=1 align=4 off=0
        0xfd, 0x0c, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, // v128.const
        0xfd, 0xae, 0x01, // i32x4.add (non-memory SIMD op!)
        0xfd, 0x0c, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, // identity shuffle mask
        0xfd, 0x0e, // i8x16.swizzle (non-memory SIMD op!)
        0xfd, 0x0b, 0x04, 0x00, // v128.store mem=0 align=4 off=0
        // i32.load mem=1 at 0
        0x41, 0x00, 0x28, 0x42, 0x01, 0x00,
      ]),
    ]),
    // Active data segment initializing mem1 at offset 0
    sec(11, [0x01, 0x02, 0x01, 0x41, 0x00, WASM_END_BYTE, 0x04, 0x11, 0x22, 0x33, 0x44]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(simdRoDataMod)), true, "V8 must accept SIMD rodata-memory module");
  const simdVerify = verifyWasmModuleLeaf(simdRoDataMod, {
    profile: WASM32_SIMD_PROFILE,
    requireReadOnlyMemory1: true,
  });
  assert.equal(simdVerify.ok, true, `SIMD rodata-memory verification must succeed: ${simdVerify.message}`);
  assert.equal(simdVerify.rodata_memory1?.mem1Loads, 2);
  assert.equal(simdVerify.rodata_memory1?.mem1CopySources, 1);
  assert.equal(simdVerify.rodata_memory1?.mem1MaxPages, 4);

  // Positive 2: 3-memory module (mem0 heap, mem1 rodata, mem2 mutable scratch) passes rodata proof.
  const threeMemMod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01]),
    sec(10, [
      0x01,
      ...body([
        0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x02, 0x00, // store to mem2 (allowed!)
        0x41, 0x00, 0x28, 0x42, 0x01, 0x00, // load from mem1
      ]),
    ]),
  );
  const threeMemRo = verifyWasmReadOnlyMemory1(threeMemMod);
  assert.equal(threeMemRo.ok, true, threeMemRo.ok ? "" : threeMemRo.message);

  // Negative 1: intra-module helper callee writing mem1 via `v128.store32_lane` fails closed (`wasm-rodata-mem1-store`).
  const calleeStoreMod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x02, 0x00, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, ...utf8("entry"), 0x00, 0x00]),
    sec(10, [
      0x02,
      ...body([0x10, 0x01]), // entry calls helper 1
      ...body([
        0x41, 0x00,
        0xfd, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xfd, 0x5a, 0x42, 0x01, 0x00, 0x00, // v128.store32_lane mem=1!
      ]),
    ]),
  );
  const calleeBad = verifyWasmModuleLeaf(calleeStoreMod, {
    profile: WASM32_SIMD_PROFILE,
    requireReadOnlyMemory1: true,
  });
  assert.equal(calleeBad.ok, false);
  assert.equal(calleeBad.code, "wasm-rodata-mem1-store");

  // Negative 2: shared mem1 (`0x03`) ALWAYS fails (`wasm-rodata-mem1-invalid-flags`).
  const sharedMem1Mod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x03, 0x01, 0x01, 0x03, 0x01, 0x01]),
    sec(10, [0x01, ...body([])]),
  );
  const sharedBad = verifyWasmReadOnlyMemory1(sharedMem1Mod);
  assert.equal(sharedBad.ok, false);
  if (!sharedBad.ok) assert.equal(sharedBad.code, "wasm-rodata-mem1-invalid-flags");

  // Negative 3: atomic wait32 on mem1 fails (`wasm-rodata-mem1-atomic-write`), while atomic load on mem1 passes.
  const atomicWaitMem1 = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x00, 0x42, 0x00, 0xfe, 0x01, 0x42, 0x01, 0x00])]),
  );
  const atomicWaitBad = verifyWasmReadOnlyMemory1(atomicWaitMem1);
  assert.equal(atomicWaitBad.ok, false);
  if (!atomicWaitBad.ok) assert.equal(atomicWaitBad.code, "wasm-rodata-mem1-atomic-write");

  // Positive 3 & Negative 4: exported/imported attestation + host write refusal (`wasm-rodata-mem1-host-write`).
  const exportedMem1Mod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, ...utf8("ro_tbl"), 0x02, 0x01]),
    sec(10, [0x01, ...body([])]),
  );
  const expNoAttest = verifyWasmReadOnlyMemory1(exportedMem1Mod);
  assert.equal(expNoAttest.ok, false);
  if (!expNoAttest.ok) assert.equal(expNoAttest.code, "wasm-rodata-mem1-exported");

  const expAttested = verifyWasmReadOnlyMemory1(exportedMem1Mod, { attestedReadOnlyExportMem1: true });
  assert.equal(expAttested.ok, true, expAttested.ok ? "" : expAttested.message);
  if (expAttested.ok) assert.equal(expAttested.mem1ExportedRoAttested, true);

  // Exported mem1 + unmodeled foreign host import -> refused (`wasm-rodata-mem1-host-write`) even with RO attestation!
  const expWithForeignImport = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [0x01, ...utf8("env"), ...utf8("mystery"), 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, ...utf8("ro_tbl"), 0x02, 0x01]),
    sec(10, [0x01, ...body([0x10, 0x00])]),
  );
  const foreignHostBad = verifyWasmReadOnlyMemory1(expWithForeignImport, { attestedReadOnlyExportMem1: true });
  assert.equal(foreignHostBad.ok, false);
  if (!foreignHostBad.ok) assert.equal(foreignHostBad.code, "wasm-rodata-mem1-host-write");

  // Browser host import declaring write span on mem1 -> refused (`wasm-rodata-mem1-host-write`)!
  const writeMem1Host = parseBrowserHostImportsJson(
    JSON.stringify({
      schema: "zerolang-wasm-host-imports-v1",
      imports: [
        {
          module: "env",
          name: "clobber_tbl",
          params: ["i32", "i32"],
          results: [],
          memory_effect: "write_declared",
          global_effect: "none",
          table_effect: "none",
          reentry: "none",
          declared_spans: [{ ptr_param: 0, len_param: 1, access: "write", mem_idx: 1 }],
        },
      ],
    }),
    false,
  );
  assert.equal(writeMem1Host.ok, true);
  if (writeMem1Host.ok) {
    const modWithMem1Writer = mod(
      sec(1, [0x02, 0x60, 0x02, 0x7f, 0x7f, 0x00, 0x60, 0x00, 0x00]),
      sec(2, [0x01, ...utf8("env"), ...utf8("clobber_tbl"), 0x00, 0x00]),
      sec(3, [0x01, 0x01]),
      sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
      sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x04, 0x10, 0x00])]),
    );
    const hostWriteBad = verifyWasmModuleLeaf(modWithMem1Writer, {
      profile: WASM32_BROWSER_PROFILE,
      hostImports: writeMem1Host.imports,
      requireReadOnlyMemory1: true,
    });
    assert.equal(hostWriteBad.ok, false);
    assert.equal(hostWriteBad.code, "wasm-rodata-mem1-host-write");
  }

  // Exported mem1 + call_indirect through imported table -> refused (`wasm-rodata-mem1-host-write`)!
  const expWithImportedTable = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [0x01, ...utf8("env"), ...utf8("tbl"), 0x01, 0x70, 0x00, 0x01]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, ...utf8("ro_tbl"), 0x02, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x11, 0x00, 0x00])]),
  );
  const impTableBad = verifyWasmReadOnlyMemory1(expWithImportedTable, { attestedReadOnlyExportMem1: true });
  assert.equal(impTableBad.ok, false);
  if (!impTableBad.ok) assert.equal(impTableBad.code, "wasm-rodata-mem1-host-write");

  // Direct AST call (`verifyDecodedWasmReadOnlyMemory1`) on wasm64 multi-memory module.
  const wasm64RoMod = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7e]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x05, 0x01, 0x01, 0x05, 0x01, 0x02]),
    sec(10, [0x01, ...body([0x42, 0x00, 0x29, 0x43, 0x01, 0x00])]),
  );
  const dec64 = decodeWasmModule(wasm64RoMod, { memory64: true });
  assert.equal(dec64.ok, true);
  if (dec64.ok) {
    assert.equal(verifyDecodedWasmReadOnlyMemory1(dec64.module).ok, false);
    const ok64 = verifyDecodedWasmReadOnlyMemory1(dec64.module, { memory64: true });
    assert.equal(ok64.ok, true, ok64.ok ? "" : ok64.message);
    if (ok64.ok) assert.equal(ok64.mem1Loads, 1);
  }
  const verify64 = verifyWasmModuleLeaf(wasm64RoMod, {
    profile: WASM64_SIMD_PROFILE,
    requireReadOnlyMemory1: true,
  });
  assert.equal(verify64.ok, true, verify64.message);
});

test("single-memory consumers (interpreter, ownership) fail closed on non-zero memIdx, and CLI validate-wasm/verify-wasm-leaf accept multi-memory", () => {
  // Single-memory module with non-zero memIdx=1 instruction fails closed in interpreter decoder!
  const singleMemBadInsn = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x28, 0x42, 0x01, 0x00])]),
  );
  assert.equal(decodeInterpWasmModule(new Uint8Array(singleMemBadInsn)).ok, false);

  // Threads ownership checker fails closed on 2-memory modules (`invalid-ownership-spec`) AND on
  // single-memory modules carrying a non-zero memIdx instruction (`ownership-violation`).
  const threadsMultiMem = mod(
    sec(1, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x28, 0x42, 0x01, 0x00])]),
  );
  const decThreads2 = decodeWasmModule(threadsMultiMem, { threads: true });
  assert.equal(decThreads2.ok, true);
  if (decThreads2.ok) {
    const ownRes2 = verifyWasmThreadsOwnership(
      decThreads2.module,
      { tidParam: 0, maxThreads: 2, regions: [{ name: "all", base: 0, size: 65536, kind: "shared_ro" }] },
      WASM32_THREADS_PROFILE,
    );
    assert.equal(ownRes2.ok, false);
    if (!ownRes2.ok) assert.equal(ownRes2.code, "invalid-ownership-spec");
  }
  const threadsSingleMemBadIdx = mod(
    sec(1, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x03, 0x01, 0x01]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x28, 0x42, 0x01, 0x00])]),
  );
  const decThreads1 = decodeWasmModule(threadsSingleMemBadIdx, { threads: true });
  assert.equal(decThreads1.ok, true);
  if (decThreads1.ok) {
    const ownRes1 = verifyWasmThreadsOwnership(
      decThreads1.module,
      { tidParam: 0, maxThreads: 2, regions: [{ name: "all", base: 0, size: 65536, kind: "shared_ro" }] },
      WASM32_THREADS_PROFILE,
    );
    assert.equal(ownRes1.ok, false);
    if (!ownRes1.ok) assert.equal(ownRes1.code, "ownership-violation");
  }

  // CLI parity check (runs under Node AND ZERO_BIN=dist/zero!).
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-mm-cli-"));
  try {
    const wasmPath = join(dir, "mm-simd.wasm");
    const cliMod = mod(
      sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
      sec(3, [0x01, 0x00]),
      sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02]),
      sec(7, [0x01, ...utf8("lut"), 0x00, 0x00]),
      sec(10, [
        0x01,
        ...body([
          0x41, 0x00, 0x41, ...sleb(70000), 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x01,
          0x41, ...sleb(70000), 0x28, 0x42, 0x01, 0x00,
        ]),
      ]),
    );
    writeFileSync(wasmPath, Buffer.from(cliMod));
    const valRes = runCli(["validate-wasm", "--wasm", wasmPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(valRes.status, 0, valRes.stdout + valRes.stderr);
    const valJson = JSON.parse(valRes.stdout) as { ok: boolean; facts?: { memories: number } };
    assert.equal(valJson.ok, true);
    assert.equal(valJson.facts?.memories, 2);

    const verRes = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(verRes.status, 0, verRes.stdout + verRes.stderr);
    const verJson = JSON.parse(verRes.stdout) as { ok: boolean; code: string };
    assert.equal(verJson.ok, true);
    assert.equal(verJson.code, "verified");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regressions: aliasing imported memories invalidate mem0 struct pointer-field facts, and verify cache key includes sub-region memIdx", () => {
  // Finding 1: Two imported memories (e.g. duplicate `env.memory` imports) may alias the same
  // host WebAssembly.Memory instance, so any store/bulk/SIMD write via imported mem1 MUST
  // invalidate mem0 struct pointer-field facts; whereas a store to a module-owned (private)
  // mem1 cannot alias mem0 and preserves the struct fact.
  const structSpec: WasmStructBoundsSpec = {
    params: [{ param: 0, struct: "Node" }],
    structs: [
      {
        name: "Node",
        size: 8,
        access: "read_write",
        pointerFields: [{ offset: 0, target: "Node" }],
        intFields: [{ offset: 4, width: 4, lo: 0, hi: 100 }],
      },
    ],
  };

  // Helper builds: func(p: i32) -> i32 { <writeMem1Insns>; load p->next (mem0 off=0); load (p->next)->val (mem0 off=4) }
  const makeStructAliasMod = (mem1Imported: boolean, writeMem1Insns: readonly number[]): number[] => {
    const impSec = mem1Imported
      ? sec(2, [
          0x02,
          ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01,
          ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01,
        ])
      : sec(2, [0x01, ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01]);
    const memSec = mem1Imported ? [] : sec(5, [0x01, 0x01, 0x01, 0x01]);
    const derefNext = [
      // Load p->next from mem0 offset 0, then dereference next->val from mem0 offset 4.
      0x20, 0x00, 0x28, 0x02, 0x00,
      0x28, 0x02, 0x04,
    ];
    return mod(
      sec(1, [0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
      impSec,
      sec(3, [0x01, 0x00]),
      memSec,
      sec(7, [0x01, ...utf8("f"), 0x00, 0x00]),
      sec(10, [0x01, ...body([...writeMem1Insns, ...derefNext])]),
    );
  };

  const writeVariants: readonly { name: string; insns: number[] }[] = [
    { name: "i32.store mem1", insns: [0x41, 0x00, 0x41, 0x7f, 0x36, 0x42, 0x01, 0x00] },
    { name: "memory.fill mem1", insns: [0x41, 0x00, 0x41, 0xff, 0x00, 0x41, 0x08, 0xfc, 0x0b, 0x01] },
    { name: "memory.copy dst=1 src=0", insns: [0x41, 0x00, 0x41, 0x00, 0x41, 0x08, 0xfc, 0x0a, 0x01, 0x00] },
    {
      name: "v128.store mem1",
      insns: [
        0x41, 0x00,
        0xfd, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xfd, 0x0b, 0x44, 0x01, 0x00,
      ],
    },
  ];

  for (const variant of writeVariants) {
    // Positive control: private module-owned mem1 CANNOT alias imported mem0 -> struct deref verifies!
    const privateOk = verifyWasmModuleLeaf(makeStructAliasMod(false, variant.insns), {
      profile: WASM32_KERNEL_PROFILE,
      structBounds: structSpec,
    });
    assert.equal(privateOk.ok, true, `${variant.name} on private mem1 must preserve mem0 struct facts: ${privateOk.message}`);

    // Negative: duplicate/multiple imported memories may alias host memory -> MUST FAIL CLOSED!
    const aliasedBad = verifyWasmModuleLeaf(makeStructAliasMod(true, variant.insns), {
      profile: WASM32_KERNEL_PROFILE,
      structBounds: structSpec,
    });
    assert.equal(aliasedBad.ok, false, `${variant.name} on duplicate imported mem1 must fail closed`);
    assert.equal(aliasedBad.code, "memory-import-alias-disallowed", `${variant.name}: expected memory-import-alias-disallowed`);
  }

  // Finding 1b (read-only sub-region bypass via duplicate `env.memory` import):
  // A module importing `env.memory` twice (mem0 and mem1) and attempting to write mem0's
  // read-only bytes through a writable sub-region on mem1 MUST fail closed in both
  // `verifyWasmModuleLeaf` and profiled `validateWasmModuleBytes`; whereas importing ONE
  // `env.memory` (mem0, read-only) plus a module-owned local mem1 (read-write) is disjoint
  // and verifies cleanly.
  const dupEnvMemSubRegionBypass = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [
      0x02,
      ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01,
      ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01,
    ]),
    sec(3, [0x01, 0x00]),
    sec(7, [0x01, ...utf8("clobber"), 0x00, 0x00]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x01, 0x00])]),
  );
  const bypassSubRegions = [
    { name: "ro0", base: 0, size: 64, access: "read" as const, memIdx: 0 },
    { name: "rw1", base: 0, size: 64, access: "read_write" as const, memIdx: 1 },
  ];
  const bypassVerify = verifyWasmModuleLeaf(dupEnvMemSubRegionBypass, {
    profile: WASM32_KERNEL_PROFILE,
    memorySubRegions: bypassSubRegions,
  });
  assert.equal(bypassVerify.ok, false, "duplicate env.memory import writing through mem1 alias must be rejected");
  assert.equal(bypassVerify.code, "memory-import-alias-disallowed");

  const bypassValidate = validateWasmModuleBytes(dupEnvMemSubRegionBypass, {
    profile: WASM32_KERNEL_PROFILE,
  });
  assert.equal(bypassValidate.ok, false, "profiled validate-wasm must reject duplicate env.memory imports");
  assert.equal(bypassValidate.code, "memory-import-alias-disallowed");

  // Patch-mode negative: two differently-named imported memories (`env.m0` + `env.m1`) can STILL
  // be bound to the same host WebAssembly.Memory instance and MUST also fail closed!
  const distinctTwoImportedMems = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [
      0x02,
      ...utf8("env"), ...utf8("m0"), 0x02, 0x01, 0x01, 0x01,
      ...utf8("env"), ...utf8("m1"), 0x02, 0x01, 0x01, 0x01,
    ]),
    sec(3, [0x01, 0x00]),
    sec(7, [0x01, ...utf8("clobber"), 0x00, 0x00]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x01, 0x00])]),
  );
  const patchAliasRes = verifyWasmModuleLeaf(distinctTwoImportedMems, {
    profile: WASM32_SIMD_PROFILE,
    patchMode: true,
    funcSelector: "clobber",
    allowedImports: ["env.m0", "env.m1"],
    memorySubRegions: bypassSubRegions,
  });
  assert.equal(patchAliasRes.ok, false, "multiple imported memories in patchMode must fail closed");
  assert.equal(patchAliasRes.code, "memory-import-alias-disallowed");

  // Positive control: 1 imported `env.memory` (mem0, read-only) + 1 locally declared mem1 (read-write)
  // are guaranteed disjoint by WebAssembly instantiation semantics and verify cleanly.
  const disjointImpPlusLocal = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [0x01, ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, ...utf8("write_local"), 0x00, 0x00]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x01, 0x00])]),
  );
  const disjointOk = verifyWasmModuleLeaf(disjointImpPlusLocal, {
    profile: WASM32_KERNEL_PROFILE,
    memorySubRegions: bypassSubRegions,
  });
  assert.equal(disjointOk.ok, true, `imported mem0 + local mem1 must verify cleanly: ${disjointOk.message}`);

  // Also verify rodata-memory refuses BOTH duplicate `(module, name)` AND distinct-name
  // imported memory #1 (`env.m0` + `env.m1`) even when `attestedImmutableMem1: true` is passed,
  // because two distinct host memory imports can still resolve to the same WebAssembly.Memory
  // (allowing stores to mem0 to mutate mem1).
  const dupImpMem1 = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [
      0x02,
      ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01,
      ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01,
    ]),
    sec(3, [0x01, 0x00]),
    sec(10, [0x01, ...body([])]),
  );
  const dupImpRo = verifyWasmReadOnlyMemory1(dupImpMem1, { attestedImmutableMem1: true });
  assert.equal(dupImpRo.ok, false, "duplicate env.memory import aliasing mem1 must fail rodata proof");
  if (!dupImpRo.ok) assert.equal(dupImpRo.code, "wasm-rodata-mem1-imported");

  const distinctImpMem1WriteMem0 = mod(
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [
      0x02,
      ...utf8("env"), ...utf8("m0"), 0x02, 0x01, 0x01, 0x01,
      ...utf8("env"), ...utf8("m1"), 0x02, 0x01, 0x01, 0x01,
    ]),
    sec(3, [0x01, 0x00]),
    // Store through mem0 could mutate mem1 if host links env.m0 and env.m1 to the same Memory!
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00])]),
  );
  const distinctImpRo = verifyWasmReadOnlyMemory1(distinctImpMem1WriteMem0, { attestedImmutableMem1: true });
  assert.equal(distinctImpRo.ok, false, "distinct imported mem0 + mem1 must fail rodata proof even with attestedImmutableMem1");
  if (!distinctImpRo.ok) assert.equal(distinctImpRo.code, "wasm-rodata-mem1-imported");
  const decDistinct = decodeWasmModule(distinctImpMem1WriteMem0);
  assert.equal(decDistinct.ok, true);
  if (decDistinct.ok) {
    const distinctAstRo = verifyDecodedWasmReadOnlyMemory1(decDistinct.module, { attestedImmutableMem1: true });
    assert.equal(distinctAstRo.ok, false, "standalone verifyDecodedWasmReadOnlyMemory1 must reject distinct imported mem0 + mem1");
    if (!distinctAstRo.ok) assert.equal(distinctAstRo.code, "wasm-rodata-mem1-imported");
  }

  // Positive control: 1 imported mem0 (`env.memory`) + 1 module-defined local mem1 writing mem0
  // and reading mem1 is guaranteed disjoint and passes `verifyWasmReadOnlyMemory1`.
  const singleImpMem0LocalMem1 = mod(
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(2, [0x01, ...utf8("env"), ...utf8("memory"), 0x02, 0x01, 0x01, 0x01]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x02]),
    sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00, 0x41, 0x00, 0x28, 0x42, 0x01, 0x00])]),
  );
  const singleImpRo = verifyWasmReadOnlyMemory1(singleImpMem0LocalMem1);
  assert.equal(singleImpRo.ok, true, singleImpRo.ok ? "" : singleImpRo.message);
  if (singleImpRo.ok) assert.equal(singleImpRo.mem1Loads, 1);

  // Finding 2: Authenticated `wasm-mod-v1` verify cache key MUST include `memorySubRegions[].memIdx`
  // so an approval cached under `memIdx: 1` can NEVER be reused under `memIdx: 0`.
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-mm-cache-"));
  try {
    const cacheDir = join(dir, "cache");
    const keyPath = join(dir, "cache-key");
    const fp = "sha256:test-wasm-mm-cache-fp";
    const env = { ZERO_NO_CACHE: "0" };

    const cap = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(cap !== null, "expected VerifyCacheCapability");

    const keyMem0 = buildWasmModuleCacheKey(
      cap,
      WASM32_SIMD_PROFILE,
      "sha256:" + "a".repeat(64),
      { memorySubRegions: [{ name: "buf", base: 0, size: 64, access: "read_write", memIdx: 0 }] },
      EMPTY_WASM_FEATURES,
    );
    const keyMem1 = buildWasmModuleCacheKey(
      cap,
      WASM32_SIMD_PROFILE,
      "sha256:" + "a".repeat(64),
      { memorySubRegions: [{ name: "buf", base: 0, size: 64, access: "read_write", memIdx: 1 }] },
      EMPTY_WASM_FEATURES,
    );
    assert.ok(keyMem0 !== null && keyMem1 !== null);
    assert.notEqual(keyMem0, keyMem1, "sub-regions differing only in memIdx must produce distinct cache keys");

    // End-to-end cache isolation: module writes ONLY to mem1[0..4].
    const writeMem1Only = mod(
      sec(1, [0x01, 0x60, 0x00, 0x00]),
      sec(3, [0x01, 0x00]),
      sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
      sec(7, [0x01, ...utf8("w1"), 0x00, 0x00]),
      sec(10, [0x01, ...body([0x41, 0x00, 0x41, 0x2a, 0x36, 0x42, 0x01, 0x00])]),
    );

    const passMem1 = verifyWasmModuleLeaf(writeMem1Only, {
      profile: WASM32_SIMD_PROFILE,
      memorySubRegions: [{ name: "buf", base: 0, size: 64, access: "read_write", memIdx: 1 }],
      verifyCache: cap,
    });
    assert.equal(passMem1.ok, true, passMem1.message);
    assert.equal(cap.stats.writes, 1);
    assert.equal(cap.flush(), true);

    // Reload cache and re-verify the EXACT SAME module bytes with `memIdx: 0`: MUST miss and FAIL CLOSED!
    const capReload = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capReload !== null);
    const failMem0 = verifyWasmModuleLeaf(writeMem1Only, {
      profile: WASM32_SIMD_PROFILE,
      memorySubRegions: [{ name: "buf", base: 0, size: 64, access: "read_write", memIdx: 0 }],
      verifyCache: capReload,
    });
    assert.equal(failMem0.ok, false, "cached memIdx=1 approval must not be reused for memIdx=0 policy");
    assert.equal(failMem0.code, "memory-region-violation");
    assert.equal(capReload.stats.hits, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
