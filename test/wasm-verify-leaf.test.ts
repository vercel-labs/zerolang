/**
 * Tests for `zero verify-wasm-leaf` (`src/wasm/verify-leaf.ts`):
 * profile allowlist, bounded loops, acyclic calls, and memory bounds with 32-bit wrap.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM_TEMPLATES,
  materializeWasmTemplate,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-verify-leaf-"));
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

function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function wasm(...sections: (readonly number[])[]): number[] {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return out;
}

const I32 = 0x7f;

test("profile allowlist accepts valid leaves and templates and refuses disallowed opcodes and side effects", () => {
  // Starter leaf `return len`: 0 locals, local.get 1, return
  const okLeaf = verifyWasmLeaf([0x00, 0x20, 0x01, 0x0f]);
  assert.equal(okLeaf.ok, true, okLeaf.message);
  assert.equal(okLeaf.code, "verified");
  assert.equal(okLeaf.oracle.used, true);

  // All 4 materialized templates verify under their own profiles.
  for (const tpl of WASM_TEMPLATES) {
    const mat = materializeWasmTemplate(tpl);
    assert.equal(mat.ok, true);
    if (!mat.ok) continue;
    const profRes = runCli([
      "verify-wasm-leaf",
      "--wasm", (() => { const f = join(fresh(), tpl.name + ".wasm"); writeFileSync(f, Buffer.from(mat.bytes)); return f; })(),
      "--target", tpl.target,
      "--profile", tpl.abi,
    ]);
    assert.equal(profRes.status, 0, `${tpl.name}: ${profRes.stdout} ${profRes.stderr}`);
  }

  // SIMD v128.const refused on leaf profile, accepted on simd profile.
  const simdLeaf = [0x00, 0xfd, 0x0c, ...new Array(16).fill(0), 0x1a, 0x20, 0x01, 0x0f];
  assert.equal(verifyWasmLeaf(simdLeaf, { profile: WASM32_LEAF_PROFILE }).code, "simd-disallowed");
  assert.equal(verifyWasmLeaf(simdLeaf, { profile: WASM32_SIMD_PROFILE }).ok, true);

  // Memory store refused on pure leaf profile, accepted on simd profile (with safe offset).
  const storeLeaf = [0x00, 0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00, 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(storeLeaf, { profile: WASM32_LEAF_PROFILE }).code, "side-effect-disallowed");
  assert.equal(verifyWasmLeaf(storeLeaf, { profile: WASM32_SIMD_PROFILE }).ok, true);

  // memory.grow refused on leaf and simd profiles.
  const growLeaf = [0x00, 0x41, 0x01, 0x40, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(growLeaf, { profile: WASM32_LEAF_PROFILE }).code, "memory-grow-disallowed");
  assert.equal(verifyWasmLeaf(growLeaf, { profile: WASM32_SIMD_PROFILE }).code, "memory-grow-disallowed");

  // call_indirect refused.
  const indirectLeaf = [0x00, 0x41, 0x00, 0x11, 0x00, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(indirectLeaf).code, "indirect-call-disallowed");

  // Capacity overflow > 256 B on leaf profile.
  const overCap = [0x00, ...new Array(260).fill(0x01), 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(overCap, { profile: WASM32_LEAF_PROFILE }).code, "capacity-overflow");
});

test("bounded loops certify bottom-tested do-while, top-tested while, countdown, and SIMD stride loops, and reject unbounded/wrapping loops", () => {
  // Positive 1: bottom-tested byte-sum loop over [ptr, ptr + len)
  // locals: 2 i32 (local 2 = i, local 3 = acc)
  const doWhileSum = [
    0x01, 0x02, I32,
    0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (len == 0) return 0
    0x03, 0x40,                                           // loop
      0x20, 0x00, 0x20, 0x02, 0x6a,                       // ptr + i
      0x2d, 0x00, 0x00,                                   // i32.load8_u
      0x20, 0x03, 0x6a, 0x21, 0x03,                       // acc += byte
      0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02,           // i = i + 1 (tee)
      0x20, 0x01, 0x49,                                   // i <u len
      0x0d, 0x00,                                         // br_if 0
    0x0b,
    0x20, 0x03, 0x0f,                                     // return acc
  ];
  const r1 = verifyWasmLeaf(doWhileSum);
  assert.equal(r1.ok, true, r1.message);
  assert.equal(r1.facts?.loops, 1);
  assert.equal(r1.facts?.boundedLoops, 1);
  assert.equal(r1.facts?.memoryOps, 1);

  // Positive 2: top-tested while loop (`block; loop; i >=u len; br_if 1; load8_u [ptr+i]; i += 1; br 0; end; end`)
  const whileSum = [
    0x01, 0x02, I32,
    0x02, 0x40,                                           // block $exit
      0x03, 0x40,                                         // loop $L
        0x20, 0x02, 0x20, 0x01, 0x4f,                     // i >=u len
        0x0d, 0x01,                                       // br_if $exit
        0x20, 0x00, 0x20, 0x02, 0x6a,                     // ptr + i
        0x2d, 0x00, 0x00,                                 // i32.load8_u
        0x20, 0x03, 0x6a, 0x21, 0x03,                     // acc += byte
        0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,         // i += 1
        0x0c, 0x00,                                       // br $L
      0x0b,
    0x0b,
    0x20, 0x03, 0x0f,
  ];
  const r2 = verifyWasmLeaf(whileSum);
  assert.equal(r2.ok, true, r2.message);
  assert.equal(r2.facts?.boundedLoops, 1);

  // Positive 3: decreasing countdown loop (`n = len; loop: n -= 1; br_if 0 (n != 0)`)
  const countdown = [
    0x01, 0x01, I32,
    0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    0x20, 0x01, 0x21, 0x02,                               // n = len
    0x03, 0x40,
      0x20, 0x02, 0x41, 0x01, 0x6b, 0x22, 0x02,           // n = n - 1 (tee)
      0x0d, 0x00,                                         // br_if 0 (n != 0)
    0x0b,
    0x20, 0x02, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(countdown).ok, true);

  // Positive 4: SIMD 16-byte stride loop (`i + 16 <=u len`, `v128.load`)
  const simdLoop = [
    0x01, 0x01, I32,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 0x02, 0x41, 0x10, 0x6a,                     // i + 16
        0x20, 0x01, 0x4b,                                 // (i + 16) >u len
        0x0d, 0x01,                                       // br_if $exit
        0x20, 0x00, 0x20, 0x02, 0x6a,                     // ptr + i
        0xfd, 0x00, 0x00, 0x00,                           // v128.load align=0 offset=0
        0x1a,                                             // drop
        0x20, 0x02, 0x41, 0x10, 0x6a, 0x21, 0x02,         // i += 16
        0x0c, 0x00,                                       // br $L
      0x0b,
    0x0b,
    0x20, 0x02, 0x0f,
  ];
  const r4 = verifyWasmLeaf(simdLoop, { profile: WASM32_SIMD_PROFILE });
  assert.equal(r4.ok, true, r4.message);
  assert.equal(r4.facts?.usesSimd, true);

  // Negative 1: unconditional infinite loop `loop; br 0; end`
  const infLoop = [0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(infLoop).code, "unbounded-loop");

  // Negative 2: loop without induction update (`br_if 0` on unmodified local 1)
  const noStep = [0x00, 0x03, 0x40, 0x20, 0x01, 0x0d, 0x00, 0x0b, 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(noStep).code, "unbounded-loop");

  // Negative 3: oscillating induction variable (+1 and -1 in same loop)
  const oscillate = [
    0x01, 0x01, I32,
    0x03, 0x40,
      0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
      0x20, 0x02, 0x41, 0x01, 0x6b, 0x22, 0x02,
      0x20, 0x01, 0x49,
      0x0d, 0x00,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(oscillate).code, "non-monotone-back-edge");

  // Negative 4: wrap-unsafe step +4 against arbitrary u32 param (param 2 is not len!)
  const wrapLoop = [
    0x01, 0x01, I32,
    0x03, 0x40,
      0x20, 0x03, 0x41, 0x04, 0x6a, 0x22, 0x03,           // i += 4
      0x20, 0x02, 0x49,                                   // i <u arbitrary_u32_param
      0x0d, 0x00,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(wrapLoop, { signature: { params: ["i32", "i32", "i32"], results: ["i32"] } }).code,
    "loop-wrap-unsafe",
  );

  // Negative 5: decrement with `>=u 0` (always true, infinite loop)
  const underflowLoop = [
    0x01, 0x01, I32,
    0x03, 0x40,
      0x20, 0x02, 0x41, 0x01, 0x6b, 0x22, 0x02,
      0x41, 0x00, 0x4f,                                   // n >=u 0
      0x0d, 0x00,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(underflowLoop).code, "loop-wrap-unsafe");
});

test("acyclic call graph check accepts DAG calls and rejects recursion, mutual cycles, unknown callees, and depth overflow", () => {
  // Acyclic module: func 0 calls pure func 1.
  const acyclicMod = wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [2, 0, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [
      2,
      ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x01]),
      ...codeBody([], [0x20, 0x01]),
    ]),
  );
  const okDag = verifyWasmModuleLeaf(acyclicMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(okDag.ok, true, okDag.message);
  assert.equal(okDag.facts?.calls, 1);

  // Direct self-recursion: func 0 calls func 0.
  const selfRecMod = wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(selfRecMod).code, "call-cycle");

  // Mutual recursion: func 0 -> func 1 -> func 0.
  const mutualRecMod = wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [2, 0, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [
      2,
      ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x01]),
      ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x00]),
    ]),
  );
  assert.equal(verifyWasmModuleLeaf(mutualRecMod).code, "call-cycle");

  // Standalone call without --calls table fails closed.
  const bareCall = [0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x01, 0x0f];
  assert.equal(verifyWasmLeaf(bareCall).code, "call-target-unknown");

  // Standalone call with pure DAG callContext passes; impure callee fails on leaf profile.
  assert.equal(
    verifyWasmLeaf(bareCall, {
      callContext: {
        selfIndex: 0,
        callees: [{ index: 1, params: ["i32", "i32"], results: ["i32"], calls: [], pure: true }],
      },
    }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf(bareCall, {
      callContext: {
        selfIndex: 0,
        callees: [{ index: 1, params: ["i32", "i32"], results: ["i32"], calls: [], pure: false }],
      },
    }).code,
    "side-effect-disallowed",
  );

  // Static call chain deeper than leaf profile's maxCallDepth (16) fails closed.
  const deepCallees = [];
  for (let i = 1; i <= 18; i++) {
    deepCallees.push({
      index: i,
      params: ["i32", "i32"] as const,
      results: ["i32"] as const,
      calls: i < 18 ? [i + 1] : [],
      pure: true,
    });
  }
  assert.equal(
    verifyWasmLeaf(bareCall, { callContext: { selfIndex: 0, callees: deepCallees } }).code,
    "call-depth-exceeded",
  );
});

test("memory bounds enforce linear memory ceiling and catch 32-bit wraparound in memarg.offset, i32.add, and width overflows", () => {
  // Positive: static constant load at exact end of 1-page (65536 B) memory: 65532 + 4 == 65536.
  const exactEndLoad = [0x00, 0x41, ...sleb(65532), 0x28, 0x02, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(exactEndLoad).ok, true);

  // Negative 1: 1 byte past end of 1-page memory: 65533 + 4 == 65537 > 65536.
  const onePastEnd = [0x00, 0x41, ...sleb(65533), 0x28, 0x02, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(onePastEnd).code, "memory-out-of-bounds");

  // Negative 2: 32-bit wrap in memarg.offset: addr = 0, offset = 0xfffffffc, width = 4 -> 0x100000000!
  const offsetWrap = [0x00, 0x41, 0x00, 0x28, 0x02, ...uleb(0xfffffffc), 0x0f];
  assert.equal(verifyWasmLeaf(offsetWrap).code, "memory-wrap-unsafe");

  // Negative 3: 32-bit wrap in addr + memarg.offset: addr = 0x80000000, offset = 0x80000000!
  const addrPlusOffsetWrap = [0x00, 0x41, ...sleb(-0x80000000), 0x28, 0x02, ...uleb(0x80000000), 0x0f];
  assert.equal(verifyWasmLeaf(addrPlusOffsetWrap).code, "memory-wrap-unsafe");

  // Negative 4: 32-bit wrap in i32.add(ptr, -1) -> loses pointer provenance -> refused!
  const ptrWrap = [0x00, 0x20, 0x00, 0x41, 0x7f, 0x6a, 0x2d, 0x00, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(ptrWrap).code, "memory-out-of-bounds");

  // Negative 5: width overflow inside loop: `i <u len` only proves 1 byte, NOT 4-byte `i32.load`!
  const widthOverflow = [
    0x01, 0x01, I32,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 0x02, 0x20, 0x01, 0x4f, // i >=u len
        0x0d, 0x01,                   // br_if $exit
        0x20, 0x00, 0x20, 0x02, 0x6a, // ptr + i
        0x28, 0x02, 0x00,             // i32.load (width 4!) -> unsafe at i = len - 1!
        0x1a,
        0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(widthOverflow).code, "memory-out-of-bounds");

  // Positive + Negative 6: bulk memory.fill bounds & 32-bit wrap check under SIMD profile.
  const okFill = [0x00, 0x41, 0x00, 0x41, 0x00, 0x41, ...sleb(1024), 0xfc, 0x0b, 0x00, 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(okFill, { profile: WASM32_SIMD_PROFILE }).ok, true);

  const wrapFill = [0x00, 0x41, ...sleb(-16), 0x41, 0x00, 0x41, 0x20, 0xfc, 0x0b, 0x00, 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(wrapFill, { profile: WASM32_SIMD_PROFILE }).code, "memory-wrap-unsafe");
});

test("zero verify-wasm-leaf CLI handles --hex, --file, --wasm, --calls, and usage errors consistently", () => {
  const dir = fresh();
  const callsPath = join(dir, "calls.json");
  writeFileSync(
    callsPath,
    JSON.stringify({
      self: 0,
      callees: [{ index: 1, params: ["i32", "i32"], results: ["i32"], calls: [], pure: true }],
    }),
  );

  const okCli = runCli([
    "verify-wasm-leaf",
    "--hex", "00 20 00 20 01 10 01 0f",
    "--calls", callsPath,
    "--json",
  ]);
  assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  const okBody = JSON.parse(okCli.stdout) as { ok: boolean; code: string; facts: { calls: number } };
  assert.equal(okBody.ok, true);
  assert.equal(okBody.code, "verified");
  assert.equal(okBody.facts.calls, 1);

  // Offset wrap rejected with exit 1.
  const wrapCli = runCli(["verify-wasm-leaf", "--hex", "00 41 00 28 02 fc ff ff ff 0f 0f"]);
  assert.equal(wrapCli.status, 1);
  assert.equal((JSON.parse(wrapCli.stdout) as { code: string }).code, "memory-wrap-unsafe");

  // Missing input exits 2.
  assert.equal(runCli(["verify-wasm-leaf"]).status, 2);
});
