/**
 * Tests for `zero verify-wasm-leaf` (`src/wasm/verify-leaf.ts`):
 * profile allowlist, bounded loops, acyclic calls, and memory bounds with 32-bit wrap.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_WASI_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM_TEMPLATES,
  checkWasmCallGraphAcyclic,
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

test("security review regressions (findings 1-9): rejects unsound bounds, stale comparisons, multi-step loops, br_table guards, dead-code leaks, if/else drops, deep chains, and huge locals", () => {
  // Finding 1: Internal callee must NOT receive unverified leaf ABI bounds `(ptr, len <= maxInputBytes)`.
  // Exported func 0 calls internal func 1 with arbitrary huge (0x7fffffff, 0x7fffffff); func 1 checks
  // `if (len == 0) return 0` and loads `[ptr + 0]`. Must fail closed!
  const internalAbiBypass = wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [2, 0, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [
      2,
      // func 0: calls func 1 with (0x7fffffff, 0x7fffffff)
      ...codeBody([], [0x41, ...sleb(0x7fffffff), 0x41, ...sleb(0x7fffffff), 0x10, 0x01]),
      // func 1 (internally called): if len == 0 return 0; load8_u(ptr)
      ...codeBody([], [
        0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 0x00, 0x2d, 0x00, 0x00,
      ]),
    ]),
  );
  assert.equal(verifyWasmModuleLeaf(internalAbiBypass).code, "memory-out-of-bounds", "Finding 1: internal callee ABI bounds refused");

  // Finding 2: Signed compare (`i32.lt_s`) without proving non-negativity must NOT grant unsigned bounds
  // (negative i32 `-1` = `0xffffffff` is `<s len` yet wraps memory address!).
  const signedNegAddr = [
    0x00,
    // params: (ptr=0, len=1, idx=2). If idx <s len (no idx >=s 0 check!), load8_u(ptr + idx).
    0x20, 0x02, 0x20, 0x01, 0x48, // idx <s len
    0x04, 0x40,
      0x20, 0x00, 0x20, 0x02, 0x6a,
      0x2d, 0x00, 0x00,
      0x0f,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(signedNegAddr, { signature: { params: ["i32", "i32", "i32"], results: ["i32"] } }).code,
    "memory-out-of-bounds",
    "Finding 2: signed lt_s without non-negativity refused",
  );

  // Finding 3: Comparison facts invalidated on local.set/tee (including facts held in another local or stack).
  const staleCmp = [
    0x01, 0x02, I32, // local 2 = idx, local 3 = saved_cond
    0x20, 0x02, 0x20, 0x01, 0x49, // idx <u len (while idx == 0)
    0x21, 0x03,                   // local.set 3 (save comparison)
    0x41, ...sleb(0x7fffffff),
    0x21, 0x02,                   // reassign idx = 0x7fffffff!
    0x20, 0x03,                   // reload stale saved_cond
    0x04, 0x40,
      0x20, 0x00, 0x20, 0x02, 0x6a,
      0x2d, 0x00, 0x00,
      0x0f,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(staleCmp).code, "memory-out-of-bounds", "Finding 3: stale comparison fact invalidated on local.set");

  // Finding 4: Two +1 updates per loop iteration sum to totalStep = 2 (NOT unit step 1),
  // so `i <u arbitrary_u32` (or `n != 0` with two -1s) must fail wrap safety!
  const doubleDecLoop = [
    0x01, 0x01, I32,
    0x20, 0x01, 0x21, 0x02, // n = len
    0x03, 0x40,
      0x20, 0x02, 0x41, 0x01, 0x6b, 0x21, 0x02, // n -= 1
      0x20, 0x02, 0x41, 0x01, 0x6b, 0x22, 0x02, // n -= 1 again (totalStep = 2!)
      0x0d, 0x00,                               // br_if 0 (n != 0): skips 0 when n is odd!
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(doubleDecLoop).code, "loop-wrap-unsafe", "Finding 4: summed loop step rejects double decrement with != 0");

  // Finding 5: `br_table` selector must NEVER be accepted as a conditional loop guard.
  const brTableLoop = [
    0x01, 0x01, I32,
    0x03, 0x40,
      0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02, // i += 1
      0x20, 0x01, 0x49,                         // i <u len (selector)
      0x0e, 0x01, 0x00, 0x00,                   // br_table [0] default 0 -> always loops!
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(brTableLoop).code, "unbounded-loop", "Finding 5: br_table selector not accepted as loop guard");

  // Finding 6: Dead code after `br` must NOT overwrite live local bounds past `end`.
  const deadCodeLeak = [
    0x00, // params: (ptr=0, len=1, raw_addr=2)
    0x02, 0x40,
      0x0c, 0x00,             // br 0 (exits block with raw_addr == top)
      0x41, 0x00, 0x21, 0x02, // dead code: raw_addr = 0!
    0x0b,
    0x20, 0x02, 0x2d, 0x00, 0x00, // load8_u(raw_addr) -> must still see raw_addr == top!
    0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(deadCodeLeak, { signature: { params: ["i32", "i32", "i32"], results: ["i32"] } }).code,
    "memory-out-of-bounds",
    "Finding 6: dead code after br does not leak bounds past end",
  );

  // Finding 7: `if`/`else` join must join BOTH the `then` arm and the `else` arm.
  const ifElseDrop = [
    0x01, 0x01, I32, // local 2 = addr
    0x20, 0x01,      // cond = len
    0x04, 0x40,
      0x41, ...sleb(0x7fffffff), 0x21, 0x02, // then: addr = 0x7fffffff (OOB!)
    0x05,
      0x41, 0x00, 0x21, 0x02,                // else: addr = 0 (in bounds)
    0x0b,
    0x20, 0x02, 0x2d, 0x00, 0x00,            // load8_u(addr) -> OOB on then arm!
    0x0f,
  ];
  assert.equal(verifyWasmLeaf(ifElseDrop).code, "memory-out-of-bounds", "Finding 7: if/else joins then arm and refuses OOB load");

  // Finding 8: Iterative call-depth check enforces cap while walking deep chains without stack overflow.
  const deepAdj = new Map<number, readonly number[]>();
  for (let i = 0; i < 5000; i++) {
    deepAdj.set(i, i < 4999 ? [i + 1] : []);
  }
  const deepRes = checkWasmCallGraphAcyclic(0, deepAdj, 16);
  assert.ok(deepRes !== null && deepRes.code === "call-depth-exceeded", "Finding 8: iterative walk caps 5000-deep chain cleanly");

  // Finding 9: Huge declared local run count (`100_000_000` i32 locals) fails cap BEFORE allocating.
  const hugeLocalsMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([[100_000_000, I32]], [0x41, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(hugeLocalsMod).code, "wasm-locals-limit", "Finding 9: locals cap enforced before allocation");

  // Finding 10 (new): Offset RHS compare (`i <u (k + 100)`) on a taken `br_if` must account for
  // the RHS displacement (`+100`) instead of treating `i <u k`, so an OOB load after the block fails.
  const offsetRhsBrIf = [
    0x01, 0x02, I32, // params: (ptr=0, len=1, raw=2); locals: k=3 (0), idx=4
    // idx = raw & 0xffff (kind="int", hi=65535), k = 0 (kind="int", hi=0, maxMinusLen=0 after len!=0)
    0x20, 0x02, 0x41, ...sleb(0xffff), 0x71, 0x21, 0x04,
    0x02, 0x40, // block $ok
      0x20, 0x04, // local.get 4 (idx)
      0x20, 0x03, // local.get 3 (k == 0)
      0x41, ...sleb(100),
      0x6a,       // k + 100 (localIdx=3, localOffset=100)
      0x49,       // idx <u (k + 100)
      0x0d, 0x00, // br_if $ok (taken exit!)
      0x41, 0x00, 0x0f, // return 0 on fallthrough
    0x0b,
    // After $ok: idx can be 99 -> load8_u(ptr + idx) is out-of-bounds when len < 100!
    0x20, 0x00, 0x20, 0x04, 0x6a,
    0x2d, 0x00, 0x00,
    0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(offsetRhsBrIf, { signature: { params: ["i32", "i32", "i32"], results: ["i32"] } }).code,
    "memory-out-of-bounds",
    "Finding 10: offset RHS compare on taken br_if accounts for displacement and refuses OOB load",
  );

  // Finding 10b: Offset RHS compare against `len + 100` on taken `br_if` refuses OOB load after block.
  const offsetLenRhsBrIf = [
    0x01, 0x01, I32, // params: (ptr=0, len=1, raw=2); local: idx=3
    0x20, 0x02, 0x41, ...sleb(0xffff), 0x71, 0x21, 0x03, // idx = raw & 0xffff (kind="int")
    0x02, 0x40,
      0x20, 0x03,
      0x20, 0x01, 0x41, ...sleb(100), 0x6a, // len + 100 (localIdx=1, localOffset=100)
      0x49,
      0x0d, 0x00,
      0x41, 0x00, 0x0f,
    0x0b,
    0x20, 0x00, 0x20, 0x03, 0x6a,
    0x2d, 0x00, 0x00,
    0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(offsetLenRhsBrIf, { signature: { params: ["i32", "i32", "i32"], results: ["i32"] } }).code,
    "memory-out-of-bounds",
    "Finding 10b: len + offset RHS compare on taken br_if refuses OOB load",
  );

  // Finding 3b: Comparison fact held ON THE STACK across local reassignment must be invalidated.
  const staleStackCmp = [
    0x01, 0x01, I32, // local 2 = idx (starts 0)
    0x20, 0x02, 0x20, 0x01, 0x49, // push (idx <u len) onto operand stack
    0x41, ...sleb(0x7fffffff),
    0x21, 0x02,                   // reassign idx = 0x7fffffff while cmp is on stack!
    0x04, 0x40,                   // if (stale cmp from stack)
      0x20, 0x00, 0x20, 0x02, 0x6a,
      0x2d, 0x00, 0x00,
      0x0f,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(staleStackCmp).code, "memory-out-of-bounds", "Finding 3b: stale stack cmp invalidated on local.set");

  // Finding 4b: Outer induction local updated inside a nested loop must not pass as fixed step.
  const nestedInductionLoop = [
    0x01, 0x02, I32, // local 2 = n, local 3 = k
    0x20, 0x01, 0x21, 0x02,
    0x03, 0x40, // outer loop
      0x03, 0x40, // inner loop updating outer n
        0x20, 0x02, 0x41, 0x01, 0x6b, 0x21, 0x02,
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x22, 0x03,
        0x41, 0x02, 0x49, 0x0d, 0x00,
      0x0b,
      0x20, 0x02, 0x0d, 0x00,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(verifyWasmLeaf(nestedInductionLoop).code, "unbounded-loop", "Finding 4b: outer induction mutated in nested loop refused");

  // Finding 11 (new): A second local mutated by a large step in a top-tested loop must NOT receive
  // loop-entry refinement from the certified induction variable's step cap.
  const secondLocalLargeStep = [
    0x01, 0x02, I32, // params: (ptr=0, len=1); locals: i=2 (0, certified +1), j=3 (0, grows by +100000)
    0x02, 0x40, // block $exit
      0x03, 0x40, // loop $L
        // Load using (j & 0x7fffffff) BEFORE j's exit guard: on iteration 1, j = 100000 (out of bounds of 1-page 65536 memory!)
        0x20, 0x03, 0x41, ...sleb(0x7fffffff), 0x71, 0x2d, 0x00, 0x00, 0x1a, // i32.load8_u(j & 0x7fffffff); drop
        0x20, 0x02, 0x20, 0x01, 0x4f, 0x0d, 0x01, // if (i >=u len) br $exit (certifies i)
        0x20, 0x03, 0x41, ...sleb(100), 0x4b, 0x0d, 0x01, // if (j >u 100) br $exit
        0x20, 0x03, 0x41, ...sleb(100000), 0x6a, 0x21, 0x03, // j += 100000 (unbounded/large step!)
        0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
        0x0c, 0x00, // br $L
      0x0b,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(secondLocalLargeStep, { memoryPages: 1 }).code,
    "memory-out-of-bounds",
    "Finding 11: second local growing by large step in top-tested loop does not get entry refinement",
  );

  // Finding 12: `--func` MUST verify the transitive closure of reachable defined callees and
  // reject the caller when any reachable helper fails verification (e.g. unbounded loop).
  const strBytes = (s: string): number[] => {
    const out = [s.length];
    for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
    return out;
  };
  const badHelperMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [2, 0, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...strBytes("entry"), 0x00, 0]),
    sec(10, [
      2,
      // func 0 ("entry"): calls helper func 1
      ...codeBody([], [0x10, 0x01]),
      // func 1 (helper): unbounded infinite loop!
      ...codeBody([], [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00]),
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(badHelperMod, { funcSelector: "entry" }).code,
    "unbounded-loop",
    "Finding 12: --func verifies transitive reachable helpers and rejects caller on bad helper",
  );

  // Finding 13: Under WASI profile (where memory.grow is allowed), memory.size must be modeled
  // conservatively over [minPages, maxPages], not as constant minPages, so address arithmetic
  // after a grow cannot be wrongly certified within initial memory.
  const growAddrMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 4]), // min 1 page (65536 B), max 4 pages
    sec(7, [1, ...strBytes("grow_load"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        // memory.grow(1); drop
        0x41, 0x01, 0x40, 0x00, 0x1a,
        // ((memory.size << 16) - 1) -> if memory.size is modeled as constant 1, gives 65535 (in bounds);
        // with conservative [1, 4], max is 262143 > 65536 -> rejected!
        0x3f, 0x00, 0x41, 0x10, 0x74, 0x41, 0x01, 0x6b,
        0x2d, 0x00, 0x00,
      ]),
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(growAddrMod, { profile: WASM32_WASI_PROFILE }).code,
    "memory-out-of-bounds",
    "Finding 13: memory.size modeled conservatively over [min, max] when memory.grow is allowed",
  );

  // Finding 14: Reassigning the length parameter (local 1) MUST revoke its trusted input-span
  // provenance in both conditional guards and loop bounds.
  const reassignedLenIf = [
    0x01, 0x01, I32, // params: (ptr=0, len=1); local 2 = i (0)
    // len = len + 1000 (local 1 now exceeds the original entry input span!)
    0x20, 0x01, 0x41, ...sleb(1000), 0x6a, 0x21, 0x01,
    // Guard i <u local1 (not original entry length!) then load ptr + i -> must fail!
    0x20, 0x02, 0x20, 0x01, 0x49,
    0x04, 0x40,
      0x20, 0x00, 0x20, 0x02, 0x6a,
      0x2d, 0x00, 0x00,
      0x0f,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(reassignedLenIf).code,
    "memory-out-of-bounds",
    "Finding 14a: reassigned local 1 loses entry-length provenance in if guard",
  );

  const reassignedLenLoop = [
    0x01, 0x01, I32, // params: (ptr=0, len=1); local 2 = i (0)
    0x20, 0x01, 0x41, ...sleb(1000), 0x6a, 0x21, 0x01, // local 1 = len + 1000
    0x02, 0x40,
      0x03, 0x40,
        0x20, 0x02, 0x20, 0x01, 0x4f, 0x0d, 0x01, // if (i >=u local1) br $exit
        0x20, 0x00, 0x20, 0x02, 0x6a,
        0x2d, 0x00, 0x00, 0x1a, // load8_u(ptr + i) -> past original entry span!
        0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(reassignedLenLoop).code,
    "memory-out-of-bounds",
    "Finding 14b: reassigned local 1 loses entry-length provenance in loop certification",
  );

  // Finding 15: Prebuilt callee map scales linearly across a 500-function module without N*N rebuild.
  const nFuncs = 500;
  const funcTypeList = new Array<number>(nFuncs).fill(0);
  const bodies: number[] = [];
  for (let i = 0; i < nFuncs; i++) {
    bodies.push(...codeBody([], [0x41, 0x00]));
  }
  const manyFuncsMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [...uleb(nFuncs), ...funcTypeList]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [...uleb(nFuncs), ...bodies]),
  );
  const tMany0 = performance.now();
  const manyRes = verifyWasmModuleLeaf(manyFuncsMod);
  const tManyMs = performance.now() - tMany0;
  assert.equal(manyRes.ok, true, manyRes.message);
  assert.ok(tManyMs < 2000, `500-function module verifies linearly with prebuilt callee map (took ${tManyMs.toFixed(1)} ms)`);

  // Finding 16: Oversized first body + 2000 callers over a shared helper DAG must reject
  // immediately on body capacity and memoize call-graph depth O(V+E) under workBudget.
  {
    const nHelpers = 40;
    const nCallers = 2000;
    const totalFuncs = 1 + nCallers + nHelpers;
    const funcTypes = new Array<number>(totalFuncs).fill(0);
    const bigBody = codeBody([], new Array<number>(5000).fill(0x01));
    const modBodies: number[] = [...bigBody];
    const helperStart = 1 + nCallers;
    for (let i = 0; i < nCallers; i++) {
      modBodies.push(...codeBody([], [0x10, ...uleb(helperStart)]));
    }
    for (let i = 0; i < nHelpers; i++) {
      const insns: number[] = [];
      if (i + 1 < nHelpers && i < 4) {
        for (let j = i + 1; j < nHelpers; j++) insns.push(0x10, ...uleb(helperStart + j));
      }
      modBodies.push(...codeBody([], insns));
    }
    const oversizedCallGraphMod = wasm(
      sec(1, [1, ...funcType([], [])]),
      sec(3, [...uleb(totalFuncs), ...funcTypes]),
      sec(5, [1, 0x01, 1, 1]),
      sec(10, [...uleb(totalFuncs), ...modBodies]),
    );
    const t0 = performance.now();
    const r = verifyWasmModuleLeaf(oversizedCallGraphMod);
    const elapsed = performance.now() - t0;
    assert.equal(r.code, "capacity-overflow", "Finding 16: oversized first body rejected before call-graph traversal");
    assert.ok(elapsed < 500, `Finding 16: memoized preflight + early capacity rejection stayed fast (${elapsed.toFixed(1)} ms)`);
  }

  // Finding 17: Enclosing if-comparison followed by another counter update before the back
  // branch MUST NOT reuse the stale comparison to certify a loop-entry bound.
  const staleIfBackEdge = [
    0x01, 0x01, I32, // local 2 = i (0)
    0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (len == 0) return 0
    0x03, 0x40, // loop
      0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x1a, // load8_u(ptr + i) -> OOB on iter 2!
      0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i = i + 1 (unconditional increment)
      0x20, 0x02, 0x20, 0x01, 0x49, // i <u len (enclosing compare)
      0x04, 0x40, // if
        0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i = i + 1 (ANOTHER update before back branch!)
        0x0c, 0x01, // br $loop
      0x0b,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(staleIfBackEdge).ok,
    false,
    "Finding 17: stale enclosing if-comparison after counter update before back branch is rejected",
  );

  // Finding 18: Reassigning local 1 (`local 1 = 1000`) when entry_len may be 0 MUST NOT
  // satisfy loop-entry `entryFitsRel` by checking `locals[1].lo >= 1` without `kind === "len"`.
  const reassignedLenEntryFits = [
    0x01, 0x02, I32, // local 2 = i (0), local 3 = saved_len
    0x20, 0x01, 0x21, 0x03, // local 3 = entry len
    0x41, ...sleb(1000), 0x21, 0x01, // local 1 = 1000 (loses "len" provenance!)
    0x03, 0x40,
      0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x1a, // load8_u(ptr + i) -> OOB when entry_len == 0!
      0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02, // i = i + 1
      0x20, 0x03, 0x49, 0x0d, 0x00, // br_if $loop (i <u saved_len)
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  assert.equal(
    verifyWasmLeaf(reassignedLenEntryFits).code,
    "memory-out-of-bounds",
    "Finding 18: reassigned local 1 loses entry-length provenance in loop entry refinement check",
  );
});

test("wasm module with multiple memories tracks memory 0 bounds per index instead of using the last memory", () => {
  const sec = (id: number, payload: number[]): number[] => [id, payload.length, ...payload];
  // Function body: 0 locals, i32.const 0, i32.load align=2 offset=0, end
  const loadZeroBody = [0x00, 0x41, 0x00, 0x28, 0x02, 0x00, 0x0b];
  // Memory 0 has 0 pages (0 bytes), memory 1 has 1 page (65536 bytes).
  const multiMemWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    ...sec(3, [0x01, 0x00]),
    ...sec(5, [0x02, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01]),
    ...sec(10, [0x01, loadZeroBody.length, ...loadZeroBody]),
  ];

  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-multimem-"));
  try {
    const wasmPath = join(dir, "multi.wasm");
    writeFileSync(wasmPath, Buffer.from(multiMemWasm));
    const cliRes = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--json"]);
    assert.equal(cliRes.status, 1, "load on 0-byte memory 0 must fail even when memory 1 has 1 page");
    const rep = JSON.parse(cliRes.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "memory-wrap-unsafe");

    // Memory 0 has 1 page (65536 B), memory 1 has 2 pages (131072 B) under wasi profile:
    // loading offset 70000 from memory 0 must fail with memory-out-of-bounds.
    const load70kBody = [0x00, 0x41, 0xf0, 0xa2, 0x04, 0x28, 0x02, 0x00, 0x0b];
    const multiWasiWasm = [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
      ...sec(3, [0x01, 0x00]),
      ...sec(5, [0x02, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02]),
      ...sec(10, [0x01, load70kBody.length, ...load70kBody]),
    ];
    const wasm2Path = join(dir, "multi-wasi.wasm");
    writeFileSync(wasm2Path, Buffer.from(multiWasiWasm));
    const cliRes2 = runCli(["verify-wasm-leaf", "--wasm", wasm2Path, "--profile", "zerolang-wasm32-wasi-v1", "--json"]);
    assert.equal(cliRes2.status, 1, "load at 70000 on 1-page memory 0 must fail even when memory 1 has 2 pages");
    const rep2 = JSON.parse(cliRes2.stdout) as { ok: boolean; code: string };
    assert.equal(rep2.ok, false);
    assert.equal(rep2.code, "memory-out-of-bounds");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm verifier loop invariant inference does not reset unchanged locals to zero", () => {
  // local 2 = i (0), local 3 = bound = 100000 (unchanged inside loop).
  // Loop loads i32 at address i while i <=u bound -> OOB past 65536-byte memory.
  const oobHex = [
    "01 02 7f",
    "41 a0 8d 06 21 03",
    "03 40",
    "20 02 28 02 00 1a",
    "20 02 41 01 6a 22 02",
    "20 03 4d 0d 00",
    "0b",
    "41 00 0f",
  ].join(" ");
  const cliBad = runCli(["verify-wasm-leaf", "--hex", oobHex, "--json"]);
  assert.equal(cliBad.status, 1, "unchanged bound=100000 must not be reset to 0 in loop invariant inference");
  const badRep = JSON.parse(cliBad.stdout) as { ok: boolean; code: string };
  assert.equal(badRep.ok, false);
  assert.equal(badRep.code, "memory-out-of-bounds");

  // Same loop with bound = 100 (within 65536-byte memory) still verifies.
  const okHex = [
    "01 02 7f",
    "41 e4 00 21 03",
    "03 40",
    "20 02 28 02 00 1a",
    "20 02 41 01 6a 22 02",
    "20 03 4d 0d 00",
    "0b",
    "41 00 0f",
  ].join(" ");
  const cliOk = runCli(["verify-wasm-leaf", "--hex", okHex, "--json"]);
  assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
  assert.equal((JSON.parse(cliOk.stdout) as { ok: boolean }).ok, true);
});

test("countdown loop refinement drops the pre-loop minimum so underflowing reads fail closed", () => {
  // i = 10; block { loop { if (i == 0) br $exit; if (i >u 10) br $exit; load8_u(i - 5); i -= 1; br $loop } }
  // When i reaches 4, i - 5 underflows to 0xffffffff (OOB read).
  const badCountdownHex = [
    "01 01 7f",
    "41 0a 21 02",
    "02 40",
    "03 40",
    "20 02 45 0d 01",
    "20 02 41 0a 4b 0d 01",
    "20 02 41 05 6b 2d 00 00 1a",
    "20 02 41 01 6b 21 02",
    "0c 00",
    "0b",
    "0b",
    "41 00 0f",
  ].join(" ");
  const badRes = runCli(["verify-wasm-leaf", "--hex", badCountdownHex, "--json"]);
  assert.equal(badRes.status, 1, "countdown loop reading i - 5 when i reaches 1 must be refused");
  const badRep = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
  assert.equal(badRep.ok, false);
  assert.equal(badRep.code, "memory-out-of-bounds");

  // Reading i - 1 after guarding i != 0 stays in [0, 9] and verifies cleanly.
  const goodCountdownHex = [
    "01 01 7f",
    "41 0a 21 02",
    "02 40",
    "03 40",
    "20 02 45 0d 01",
    "20 02 41 0a 4b 0d 01",
    "20 02 41 01 6b 2d 00 00 1a",
    "20 02 41 01 6b 21 02",
    "0c 00",
    "0b",
    "0b",
    "41 00 0f",
  ].join(" ");
  const goodRes = runCli(["verify-wasm-leaf", "--hex", goodCountdownHex, "--json"]);
  assert.equal(goodRes.status, 0, goodRes.stdout + goodRes.stderr);
  assert.equal((JSON.parse(goodRes.stdout) as { ok: boolean }).ok, true);
});

test("repeated br_table targets are deduplicated and stay within bounded memory and time", () => {
  const uleb = (n: number): number[] => {
    const out: number[] = [];
    let v = n;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v !== 0) b |= 0x80;
      out.push(b);
    } while (v !== 0);
    return out;
  };

  // 128 locals + loop with br_table repeating depth 0 4000 times.
  const repeatedTargets = new Array<number>(4000).fill(0);
  const body = [
    0x01, ...uleb(128), I32,
    0x03, 0x40,
      0x41, 0x00,
      0x0e, ...uleb(repeatedTargets.length), ...repeatedTargets, 0x00,
    0x0b,
    0x41, 0x00, 0x0f,
  ];
  const t0 = performance.now();
  const heapBefore = process.memoryUsage().heapUsed;
  const res = verifyWasmLeaf(body, { profile: WASM32_WASI_PROFILE, skipOracle: true });
  const elapsedMs = performance.now() - t0;
  const heapDelta = process.memoryUsage().heapUsed - heapBefore;

  assert.equal(res.ok, false);
  assert.equal(res.code, "unbounded-loop");
  assert.ok(elapsedMs < 1000, `deduplicated br_table took too long: ${String(elapsedMs)} ms`);
  assert.ok(heapDelta < 16 * 1024 * 1024, `deduplicated br_table allocated too much heap: ${String(heapDelta)} bytes`);

  // CLI parity check via --file with repeated br_table targets.
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-brtable-"));
  try {
    const hexPath = join(dir, "brtable.hex");
    const hexStr = body.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    writeFileSync(hexPath, "0000: " + hexStr + "\n");
    const cliRes = runCli(["verify-wasm-leaf", "--file", hexPath, "--profile", "zerolang-wasm32-wasi-v1", "--json"]);
    assert.equal(cliRes.status, 1);
    const cliRep = JSON.parse(cliRes.stdout) as { ok: boolean; code: string };
    assert.equal(cliRep.ok, false);
    assert.equal(cliRep.code, "unbounded-loop");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verified reference types: params, results, locals, ref.*, typed select, and local table ops (accept and refuse)", () => {
  const FUNCREF = 0x70;
  const EXTERNREF = 0x6f;
  const encStr = (s: string): number[] => [...uleb(s.length), ...[...s].map((c) => c.charCodeAt(0))];

  // --- ACCEPT CASES ---

  // 1. Raw leaf: externref/funcref params, results, locals, ref.null, ref.is_null, typed select.
  assert.equal(
    verifyWasmLeaf([0x00, 0x20, 0x00, 0x0b], { signature: { params: ["externref"], results: ["externref"] } }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf([0x00, 0x20, 0x00, 0x0b], { signature: { params: ["funcref"], results: ["funcref"] } }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf([0x01, 0x01, EXTERNREF, 0x20, 0x00, 0xd1, 0x0b], { signature: { params: [], results: ["i32"] } }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf([0x00, 0xd0, EXTERNREF, 0xd1, 0x0b], { signature: { params: [], results: ["i32"] } }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf([0x00, 0xd0, FUNCREF, 0xd1, 0x0b], { signature: { params: [], results: ["i32"] } }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf(
      [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x1c, 0x01, EXTERNREF, 0x0b],
      { signature: { params: ["externref", "externref", "i32"], results: ["externref"] } },
    ).ok,
    true,
  );

  // 2. Module: ref.null, ref.is_null, ref.func (declared via export & declarative elem), typed select, ref global,
  //    table.size, bounded table.get (const + guarded + bounded loop), and bounded table.set on stateful profile.
  const fullRefMod = wasm(
    sec(1, [
      6,
      ...funcType([EXTERNREF], [I32]),                         // 0: is_null_ext
      ...funcType([], [FUNCREF]),                              // 1: get_declared_func
      ...funcType([I32], [EXTERNREF]),                         // 2: table_get_guarded
      ...funcType([I32, EXTERNREF], []),                       // 3: table_set_guarded
      ...funcType([], [I32]),                                  // 4: count_non_null_loop
      ...funcType([EXTERNREF, EXTERNREF, I32], [EXTERNREF]),   // 5: pick_ref
    ]),
    sec(3, [6, 0, 1, 2, 3, 4, 5]),
    sec(4, [1, EXTERNREF, 0x01, 4, 4]), // local externref table of size 4
    sec(6, [1, EXTERNREF, 0x00, 0xd0, EXTERNREF, 0x0b]), // immutable null externref global
    sec(7, [
      6,
      ...encStr("is_null_ext"), 0x00, 0,
      ...encStr("get_func"), 0x00, 1,
      ...encStr("tget"), 0x00, 2,
      ...encStr("tset"), 0x00, 3,
      ...encStr("count"), 0x00, 4,
      ...encStr("pick"), 0x00, 5,
    ]),
    // Declarative element segment declaring func 0 (`0x03`, elemkind `0x00`, vec(funcidx)).
    sec(9, [1, 0x03, 0x00, 1, 0]),
    sec(10, [
      6,
      // func 0: local.get 0; ref.is_null
      ...codeBody([], [0x20, 0x00, 0xd1]),
      // func 1: ref.func 0
      ...codeBody([], [0xd2, 0x00]),
      // func 2: if (i <u table.size 0) table.get 0 else global.get 0
      ...codeBody([], [
        0x20, 0x00, 0xfc, 0x10, 0x00, 0x49,
        0x04, EXTERNREF,
          0x20, 0x00, 0x25, 0x00,
        0x05,
          0x23, 0x00,
        0x0b,
      ]),
      // func 3: if (i <u table.size 0) table.set 0
      ...codeBody([], [
        0x20, 0x00, 0xfc, 0x10, 0x00, 0x49,
        0x04, 0x40,
          0x20, 0x00, 0x20, 0x01, 0x26, 0x00,
        0x0b,
      ]),
      // func 4: bounded loop over [0, table.size 0) counting null entries via table.get 0 + ref.is_null
      ...codeBody([[2, I32]], [
        0x03, 0x40,
          0x20, 0x00, 0x25, 0x00, 0xd1,
          0x20, 0x01, 0x6a, 0x21, 0x01,
          0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00,
          0xfc, 0x10, 0x00, 0x49,
          0x0d, 0x00,
        0x0b,
        0x20, 0x01,
      ]),
      // func 5: typed select externref
      ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x1c, 0x01, EXTERNREF]),
    ]),
  );

  // Stateful profiles accept the entire module (including table.set).
  const simdOk = verifyWasmModuleLeaf(fullRefMod, { profile: WASM32_SIMD_PROFILE });
  assert.equal(simdOk.ok, true, simdOk.message);
  const browserOk = verifyWasmModuleLeaf(fullRefMod, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(browserOk.ok, true, browserOk.message);

  // Pure leaf profile rejects func 3 (table.set), while accepting pure functions (e.g. count, tget, is_null_ext, get_func).
  assert.equal(verifyWasmModuleLeaf(fullRefMod, { profile: WASM32_LEAF_PROFILE }).code, "side-effect-disallowed");
  assert.equal(verifyWasmModuleLeaf(fullRefMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "count" }).ok, true);
  assert.equal(verifyWasmModuleLeaf(fullRefMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "tget" }).ok, true);
  assert.equal(verifyWasmModuleLeaf(fullRefMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "get_func" }).ok, true);

  // --- REFUSE CASES ---

  // 3. Untyped select (0x1b) on externref or funcref MUST fail closed (invalid WebAssembly).
  const badUntypedSelectMod = wasm(
    sec(1, [1, ...funcType([EXTERNREF, EXTERNREF, I32], [EXTERNREF])]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x1b])]),
  );
  assert.equal(verifyWasmModuleLeaf(badUntypedSelectMod).code, "wasm-type-mismatch");
  assert.equal(
    verifyWasmLeaf(
      [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x1b, 0x0b],
      { signature: { params: ["funcref", "funcref", "i32"], results: ["funcref"] } },
    ).code,
    "wasm-type-mismatch",
  );

  // 4. Typed select with v128 on non-SIMD leaf profile MUST fail closed.
  assert.equal(
    verifyWasmLeaf([0x00, 0x00, 0x1c, 0x01, 0x7b, 0x0b], { profile: WASM32_LEAF_PROFILE, signature: { params: [], results: ["i32"] } }).code,
    "simd-disallowed",
  );

  // 5. ref.is_null on non-ref i32 MUST fail closed.
  assert.equal(
    verifyWasmLeaf([0x00, 0x41, 0x00, 0xd1, 0x0b], { signature: { params: [], results: ["i32"] } }).code,
    "wasm-type-mismatch",
  );

  // 6. ref.func on undeclared function index or unknown function index MUST fail closed.
  const undeclaredRefFuncMod = wasm(
    sec(1, [1, ...funcType([], [FUNCREF])]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([], [0xd2, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(undeclaredRefFuncMod).code, "wasm-undeclared-func-ref");
  const unknownRefFuncMod = wasm(
    sec(1, [1, ...funcType([], [FUNCREF])]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([], [0xd2, 0x05])]),
  );
  assert.equal(verifyWasmModuleLeaf(unknownRefFuncMod).code, "wasm-unknown-func");
  assert.equal(
    verifyWasmLeaf([0x00, 0xd2, 0x00, 0x0b], { signature: { params: [], results: ["funcref"] } }).code,
    "wasm-unknown-func",
  );

  // 7. Ref values are opaque and can NEVER be dereferenced as memory or used in arithmetic.
  const refAsMemAddrMod = wasm(
    sec(1, [1, ...funcType([EXTERNREF], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([], [0x20, 0x00, 0x28, 0x02, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(refAsMemAddrMod).code, "wasm-type-mismatch");
  const funcrefAsMemAddrMod = wasm(
    sec(1, [1, ...funcType([FUNCREF], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([], [0x20, 0x00, 0x28, 0x02, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(funcrefAsMemAddrMod).code, "wasm-type-mismatch");

  // 8. Table bounds & type & side-effect refusals:
  //    a) Unchecked i32 param index into table.get -> table-out-of-bounds
  const uncheckedTableGetMod = wasm(
    sec(1, [1, ...funcType([I32], [EXTERNREF])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 4, 4]),
    sec(10, [1, ...codeBody([], [0x20, 0x00, 0x25, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(uncheckedTableGetMod).code, "table-out-of-bounds");

  //    b) Constant OOB index (4 on size-4 table) -> table-out-of-bounds
  const oobConstTableGetMod = wasm(
    sec(1, [1, ...funcType([], [EXTERNREF])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 4, 4]),
    sec(10, [1, ...codeBody([], [0x41, 0x04, 0x25, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(oobConstTableGetMod).code, "table-out-of-bounds");

  //    c) table.set type mismatch (funcref into externref table) -> wasm-type-mismatch
  const wrongRefTableSetMod = wasm(
    sec(1, [1, ...funcType([FUNCREF], [])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 4, 4]),
    sec(10, [1, ...codeBody([], [0x41, 0x00, 0x20, 0x00, 0x26, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(wrongRefTableSetMod, { profile: WASM32_SIMD_PROFILE }).code, "wasm-type-mismatch");

  //    d) Unknown table index -> wasm-unknown-table
  const unknownTableMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([], [0xfc, 0x10, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(unknownTableMod).code, "wasm-unknown-table");

  //    e) Imported table -> import-not-allowed
  const importedTableMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(2, [1, ...encStr("env"), ...encStr("tbl"), 0x01, EXTERNREF, 0x01, 4, 4]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([], [0xfc, 0x10, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(importedTableMod, { profile: WASM32_SIMD_PROFILE }).code, "import-not-allowed");

  //    f) Pure profile calling helper that does table.set -> side-effect-disallowed
  const impureTableHelperMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [2, 0, 0]),
    sec(4, [1, EXTERNREF, 0x01, 2, 2]),
    sec(7, [1, ...encStr("entry"), 0x00, 0]),
    sec(10, [
      2,
      ...codeBody([], [0x10, 0x01]),
      ...codeBody([], [0x41, 0x00, 0xd0, EXTERNREF, 0x26, 0x00]),
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(impureTableHelperMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "entry" }).code,
    "side-effect-disallowed",
  );

  //    g) Disallowed table opcodes (table.grow, non-immutable call_indirect) remain refused,
  //       and cyclic call_indirect through an immutable table is rejected as call-cycle.
  const tableGrowMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 2, 4]),
    sec(10, [1, ...codeBody([], [0xd0, EXTERNREF, 0x41, 0x01, 0xfc, 0x0f, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(tableGrowMod, { profile: WASM32_SIMD_PROFILE }).code, "opcode-not-allowed");

  const cyclicCallIndirectMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, FUNCREF, 0x01, 1, 1]),
    sec(9, [1, 0x00, 0x41, 0x00, 0x0b, 1, 0]),
    sec(10, [1, ...codeBody([], [0x41, 0x00, 0x11, 0x00, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(cyclicCallIndirectMod, { profile: WASM32_SIMD_PROFILE }).code, "call-cycle");

  const growableCallIndirectMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, FUNCREF, 0x01, 1, 2]),
    sec(9, [1, 0x00, 0x41, 0x00, 0x0b, 1, 0]),
    sec(10, [1, ...codeBody([], [0x41, 0x00, 0x11, 0x00, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(growableCallIndirectMod, { profile: WASM32_SIMD_PROFILE }).code, "indirect-call-disallowed");

  // 9. Invalid module global initializer, table limits, and element segment type mismatch MUST fail closed.
  const badGlobalInitMod = wasm(
    sec(1, [1, ...funcType([], [EXTERNREF])]),
    sec(3, [1, 0]),
    sec(6, [1, EXTERNREF, 0x00, 0x41, 0x00, 0x0b]),
    sec(10, [1, ...codeBody([], [0x23, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(badGlobalInitMod).code, "wasm-type-mismatch");

  const badTableLimitsMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 5, 2]),
    sec(10, [1, ...codeBody([], [0x41, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(badTableLimitsMod).code, "wasm-table-limit-invalid");

  const badElemTypeMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 4, 4]),
    sec(9, [1, 0x00, 0x41, 0x00, 0x0b, 1, 0]),
    sec(10, [1, ...codeBody([], [0x41, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(badElemTypeMod).code, "wasm-type-mismatch");

  // 10. Empty table access and equal-arity mismatched-type br_table targets MUST fail closed.
  const emptyTableGetMod = wasm(
    sec(1, [1, ...funcType([], [EXTERNREF])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 0, 0]),
    sec(10, [1, ...codeBody([], [0x41, 0x00, 0x25, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(emptyTableGetMod).code, "table-out-of-bounds");

  const badBrTableTypeMod = wasm(
    sec(1, [1, ...funcType([I32], [I32])]),
    sec(3, [1, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x02, EXTERNREF,           // block (result externref)
          0x02, I32,               // block (result i32)
            0x41, 0x00,            // i32 value
            0x20, 0x00,            // selector
            0x0e, 0x01, 0x00, 0x01, // br_table [0 (i32)] default 1 (externref)
          0x0b,
          0x1a,
          0xd0, EXTERNREF,
        0x0b,
        0xd1,
      ]),
    ]),
  );
  assert.equal(verifyWasmModuleLeaf(badBrTableTypeMod).code, "wasm-type-mismatch");

  // 11. Local funcref table with active elem init, table.set with ref.func, table.get, and ref.is_null.
  const funcrefTableMod = wasm(
    sec(1, [
      2,
      ...funcType([], [I32]),
      ...funcType([FUNCREF], [I32]),
    ]),
    sec(3, [2, 0, 1]),
    sec(4, [1, FUNCREF, 0x01, 2, 2]),
    sec(7, [2, ...encStr("check_table"), 0x00, 0, ...encStr("is_null_fn"), 0x00, 1]),
    sec(9, [1, 0x00, 0x41, 0x00, 0x0b, 1, 0]), // active elem: slot 0 = func 0
    sec(10, [
      2,
      // func 0: table.set 0[1] = ref.func 0; return ref.is_null(table.get 0[1])
      ...codeBody([], [0x41, 0x01, 0xd2, 0x00, 0x26, 0x00, 0x41, 0x01, 0x25, 0x00, 0xd1]),
      // func 1: ref.is_null(param 0)
      ...codeBody([], [0x20, 0x00, 0xd1]),
    ]),
  );
  assert.equal(verifyWasmModuleLeaf(funcrefTableMod, { profile: WASM32_SIMD_PROFILE }).ok, true);
  assert.equal(verifyWasmModuleLeaf(funcrefTableMod, { profile: WASM32_LEAF_PROFILE }).code, "side-effect-disallowed");

  // --- CLI PARITY CHECKS (run on both Node and dist/zero via runCli) ---
  const dir = fresh();
  try {
    const goodPath = join(dir, "ref-good.wasm");
    const badSelectPath = join(dir, "ref-bad-select.wasm");
    const badBoundsPath = join(dir, "ref-bad-bounds.wasm");
    writeFileSync(goodPath, Buffer.from(fullRefMod));
    writeFileSync(badSelectPath, Buffer.from(badUntypedSelectMod));
    writeFileSync(badBoundsPath, Buffer.from(uncheckedTableGetMod));

    // verify-wasm-leaf CLI accept & refuse
    const cliGood = runCli(["verify-wasm-leaf", "--wasm", goodPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(cliGood.status, 0, `${cliGood.stdout} ${cliGood.stderr}`);
    assert.equal((JSON.parse(cliGood.stdout) as { ok: boolean }).ok, true);

    const cliGoodLeafPure = runCli(["verify-wasm-leaf", "--wasm", goodPath, "--profile", "zerolang-wasm32-leaf-v1", "--func", "count", "--json"]);
    assert.equal(cliGoodLeafPure.status, 0, `${cliGoodLeafPure.stdout} ${cliGoodLeafPure.stderr}`);

    const cliBadPureSet = runCli(["verify-wasm-leaf", "--wasm", goodPath, "--profile", "zerolang-wasm32-leaf-v1", "--json"]);
    assert.equal(cliBadPureSet.status, 1);
    assert.equal((JSON.parse(cliBadPureSet.stdout) as { code: string }).code, "side-effect-disallowed");

    const cliBadSelect = runCli(["verify-wasm-leaf", "--wasm", badSelectPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(cliBadSelect.status, 1);
    assert.equal((JSON.parse(cliBadSelect.stdout) as { code: string }).code, "wasm-type-mismatch");

    const cliBadBounds = runCli(["verify-wasm-leaf", "--wasm", badBoundsPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(cliBadBounds.status, 1);
    assert.equal((JSON.parse(cliBadBounds.stdout) as { code: string }).code, "table-out-of-bounds");

    // Raw leaf CLI with --params/--results externref
    const cliHexOk = runCli([
      "verify-wasm-leaf",
      "--hex", "00 20 00 d1 0b",
      "--params", "externref",
      "--results", "i32",
      "--json",
    ]);
    assert.equal(cliHexOk.status, 0, `${cliHexOk.stdout} ${cliHexOk.stderr}`);

    // validate-wasm CLI agrees on accept and refuse
    const valGood = runCli(["validate-wasm", "--wasm", goodPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(valGood.status, 0, `${valGood.stdout} ${valGood.stderr}`);
    const valBad = runCli(["validate-wasm", "--wasm", badSelectPath, "--profile", "zerolang-wasm32-simd-v1", "--json"]);
    assert.equal(valBad.status, 1);

    // trace CLI with externref args (null & non-null handle) and refusal on forged funcref
    const trNull = runCli(["trace", "--wasm", goodPath, "--invoke", "is_null_ext", "--arg", "externref:null", "--json"]);
    assert.equal(trNull.status, 0, `${trNull.stdout} ${trNull.stderr}`);
    assert.equal((JSON.parse(trNull.stdout) as { values: { dec: string }[] }).values[0]!.dec, "1");

    const trNonNull = runCli(["trace", "--wasm", goodPath, "--invoke", "is_null_ext", "--arg", "externref:42", "--json"]);
    assert.equal(trNonNull.status, 0, `${trNonNull.stdout} ${trNonNull.stderr}`);
    assert.equal((JSON.parse(trNonNull.stdout) as { values: { dec: string }[] }).values[0]!.dec, "0");

    const trCount = runCli(["trace", "--wasm", goodPath, "--invoke", "count", "--json"]);
    assert.equal(trCount.status, 0, `${trCount.stdout} ${trCount.stderr}`);
    assert.equal((JSON.parse(trCount.stdout) as { values: { dec: string }[] }).values[0]!.dec, "4");

    const trBadFuncref = runCli(["trace", "--wasm", goodPath, "--invoke", "is_null_ext", "--arg", "funcref:0", "--json"]);
    assert.equal(trBadFuncref.status, 2);

    // fuzz CLI on externref-parameter and funcref-parameter exports runs cleanly without prepare-error
    const fzExt = runCli(["fuzz", "--wasm", goodPath, "--invoke", "is_null_ext", "--iterations", "5", "--json"]);
    assert.equal(fzExt.status, 0, `${fzExt.stdout} ${fzExt.stderr}`);
    assert.equal((JSON.parse(fzExt.stdout) as { ok: boolean }).ok, true);

    const fnTblPath = join(dir, "funcref-tbl.wasm");
    writeFileSync(fnTblPath, Buffer.from(funcrefTableMod));
    const trFnTbl = runCli(["trace", "--wasm", fnTblPath, "--invoke", "check_table", "--json"]);
    assert.equal(trFnTbl.status, 0, `${trFnTbl.stdout} ${trFnTbl.stderr}`);
    assert.equal((JSON.parse(trFnTbl.stdout) as { values: { dec: string }[] }).values[0]!.dec, "0");

    const fzFn = runCli(["fuzz", "--wasm", fnTblPath, "--invoke", "is_null_fn", "--iterations", "5", "--json"]);
    assert.equal(fzFn.status, 0, `${fzFn.stdout} ${fzFn.stderr}`);
    assert.equal((JSON.parse(fzFn.stdout) as { ok: boolean }).ok, true);

    // project verify CLI: accepts verified externref/table project and refuses unchecked table.get project
    const projDir = join(dir, "ref-proj");
    mkdirSync(join(projDir, "tests"), { recursive: true });
    writeFileSync(join(projDir, "intent.md"), "# Ref types project\n");
    writeFileSync(join(projDir, "tests", "public.json"), "[]\n");
    writeFileSync(
      join(projDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-browser",
        abi: "zerolang-wasm32-browser-v1",
        ranges: [],
      }),
    );
    writeFileSync(join(projDir, "app"), Buffer.from(fullRefMod));
    const projOk = runCli(["verify", "--project", projDir]);
    assert.equal(projOk.status, 0, `${projOk.stdout} ${projOk.stderr}`);
    assert.equal((JSON.parse(projOk.stdout) as { ok: boolean }).ok, true);

    writeFileSync(join(projDir, "app"), Buffer.from(uncheckedTableGetMod));
    const projBad = runCli(["verify", "--project", projDir]);
    assert.equal(projBad.status, 1);
    assert.equal((JSON.parse(projBad.stdout) as { ok: boolean }).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("table.size models [min, max] conservatively when table can grow via start, unselected table.grow, or table export", () => {
  const EXTERNREF = 0x6f;
  const encStr = (s: string): number[] => [...uleb(s.length), ...[...s].map((c) => c.charCodeAt(0))];

  // 1. start function executes table.grow 0; verifying --func entry must STILL verify start and fail closed.
  const startGrowMod = wasm(
    sec(1, [
      2,
      ...funcType([], []),    // 0: start
      ...funcType([], [I32]), // 1: entry
    ]),
    sec(3, [2, 0, 1]),
    sec(4, [1, EXTERNREF, 0x01, 4, 100]), // min=4, max=100
    sec(5, [1, 0x01, 1, 1]),              // 1 page = 65536 B
    sec(7, [1, ...encStr("entry"), 0x00, 1]),
    sec(8, [0]), // start func = 0
    sec(10, [
      2,
      // func 0 (start): ref.null extern; i32.const 10; table.grow 0; drop
      ...codeBody([], [0xd0, EXTERNREF, 0x41, 0x0a, 0xfc, 0x0f, 0x00, 0x1a]),
      // func 1 (entry): i32.load8_u(table.size 0 + 65530) -> OOB once table grows past 5!
      ...codeBody([], [0xfc, 0x10, 0x00, 0x41, ...sleb(65530), 0x6a, 0x2d, 0x00, 0x00]),
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(startGrowMod, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry" }).ok,
    false,
    "start function with table.grow must not be bypassed by --func selection",
  );
  assert.equal(
    verifyWasmModuleLeaf(startGrowMod, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry" }).code,
    "opcode-not-allowed",
  );

  // 2. Unselected exported function contains table.grow 0: --func entry_oob must model table.size as [4, 100]
  //    and reject loads that only fit min=4, while --func entry_safe passes when bounds hold for all [4, 100].
  const unselectedGrowMod = wasm(
    sec(1, [
      2,
      ...funcType([], []),    // 0: grower
      ...funcType([], [I32]), // 1: entry_oob / entry_safe
    ]),
    sec(3, [3, 0, 1, 1]),
    sec(4, [1, EXTERNREF, 0x01, 4, 100]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [
      3,
      ...encStr("grower"), 0x00, 0,
      ...encStr("entry_oob"), 0x00, 1,
      ...encStr("entry_safe"), 0x00, 2,
    ]),
    sec(10, [
      3,
      // func 0: table.grow 0
      ...codeBody([], [0xd0, EXTERNREF, 0x41, 0x0a, 0xfc, 0x0f, 0x00, 0x1a]),
      // func 1 (entry_oob): table.size 0 + 65530 -> fits min=4 (65534 < 65536), OOB at max=100 (65630 >= 65536)
      ...codeBody([], [0xfc, 0x10, 0x00, 0x41, ...sleb(65530), 0x6a, 0x2d, 0x00, 0x00]),
      // func 2 (entry_safe): i32.load8_u(table.size 0) -> valid for every size in [4, 100] (100 < 65536)
      ...codeBody([], [0xfc, 0x10, 0x00, 0x2d, 0x00, 0x00]),
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(unselectedGrowMod, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry_oob" }).code,
    "memory-out-of-bounds",
  );
  assert.equal(
    verifyWasmModuleLeaf(unselectedGrowMod, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry_safe" }).ok,
    true,
  );

  // 3. Exported growable table (no table.grow opcode in Wasm, host can grow externally):
  //    table.size is [4, 100], so entry_oob fails closed while entry_safe passes.
  const exportedGrowableTableMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [2, 0, 0]),
    sec(4, [1, EXTERNREF, 0x01, 4, 100]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [
      3,
      ...encStr("tbl"), 0x01, 0,
      ...encStr("entry_oob"), 0x00, 0,
      ...encStr("entry_safe"), 0x00, 1,
    ]),
    sec(10, [
      2,
      ...codeBody([], [0xfc, 0x10, 0x00, 0x41, ...sleb(65530), 0x6a, 0x2d, 0x00, 0x00]),
      ...codeBody([], [0xfc, 0x10, 0x00, 0x2d, 0x00, 0x00]),
    ]),
  );
  assert.equal(
    verifyWasmModuleLeaf(exportedGrowableTableMod, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry_oob" }).code,
    "memory-out-of-bounds",
  );
  assert.equal(
    verifyWasmModuleLeaf(exportedGrowableTableMod, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry_safe" }).ok,
    true,
  );

  // 4. Exported unbounded table (no max): table.size is [4, U32_MAX], so unguarded load at table.size fails closed.
  const exportedUnboundedTableMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x00, 4]), // min=4, no max
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [2, ...encStr("tbl"), 0x01, 0, ...encStr("entry"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0xfc, 0x10, 0x00, 0x2d, 0x00, 0x00])]),
  );
  assert.equal(
    verifyWasmModuleLeaf(exportedUnboundedTableMod, { profile: WASM32_SIMD_PROFILE }).ok,
    false,
  );

  // 5. Private non-exported table with no table.grow anywhere in the module stays fixed at min=4.
  const fixedPrivateTableMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(4, [1, EXTERNREF, 0x01, 4, 100]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...encStr("entry"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0xfc, 0x10, 0x00, 0x41, ...sleb(65530), 0x6a, 0x2d, 0x00, 0x00])]),
  );
  assert.equal(verifyWasmModuleLeaf(fixedPrivateTableMod, { profile: WASM32_SIMD_PROFILE }).ok, true);

  // 6. Standalone verifyWasmLeaf with growable table bound defaults conservatively to [min, max].
  assert.equal(
    verifyWasmLeaf([0x00, 0xfc, 0x10, 0x00, 0x41, ...sleb(65530), 0x6a, 0x2d, 0x00, 0x00, 0x0b], {
      profile: WASM32_SIMD_PROFILE,
      signature: { params: [], results: ["i32"] },
      memoryPages: 1,
      tables: [{ elemType: "externref", min: 4, max: 100, isLocal: true }],
    }).code,
    "memory-out-of-bounds",
  );
  assert.equal(
    verifyWasmLeaf([0x00, 0xfc, 0x10, 0x00, 0x2d, 0x00, 0x00, 0x0b], {
      profile: WASM32_SIMD_PROFILE,
      signature: { params: [], results: ["i32"] },
      memoryPages: 1,
      tables: [{ elemType: "externref", min: 4, max: 100, isLocal: true }],
    }).ok,
    true,
  );

  // CLI parity check (runs on both Node and dist/zero).
  const dir = fresh();
  try {
    const startPath = join(dir, "start-grow.wasm");
    const unselPath = join(dir, "unsel-grow.wasm");
    writeFileSync(startPath, Buffer.from(startGrowMod));
    writeFileSync(unselPath, Buffer.from(unselectedGrowMod));

    const cliStart = runCli(["verify-wasm-leaf", "--wasm", startPath, "--profile", "zerolang-wasm32-simd-v1", "--func", "entry", "--json"]);
    assert.equal(cliStart.status, 1);
    assert.equal((JSON.parse(cliStart.stdout) as { code: string }).code, "opcode-not-allowed");

    const cliOob = runCli(["verify-wasm-leaf", "--wasm", unselPath, "--profile", "zerolang-wasm32-simd-v1", "--func", "entry_oob", "--json"]);
    assert.equal(cliOob.status, 1);
    assert.equal((JSON.parse(cliOob.stdout) as { code: string }).code, "memory-out-of-bounds");

    const cliSafe = runCli(["verify-wasm-leaf", "--wasm", unselPath, "--profile", "zerolang-wasm32-simd-v1", "--func", "entry_safe", "--json"]);
    assert.equal(cliSafe.status, 0, `${cliSafe.stdout} ${cliSafe.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("leaf (ptr, len) ABI grant is reported in the facts and can be refused so the bytes prove their own bounds", () => {
  // Loads one byte at address `len`: only the granted `0 <= len <= maxInputBytes` makes it safe.
  const loadAtLen = [0x00, 0x20, 0x01, 0x2d, 0x00, 0x00, 0x0b];
  // The same read with the length masked to `0..7`: the bytes prove the bound themselves.
  const maskedLoadAtLen = [0x00, 0x20, 0x01, 0x41, 0x07, 0x71, 0x2d, 0x00, 0x00, 0x0b];
  const browser = { profile: WASM32_BROWSER_PROFILE, memoryPages: 1 };

  // Positive: the default run names the assumption instead of applying it silently.
  const granted = verifyWasmLeaf(loadAtLen, browser);
  assert.equal(granted.ok, true, granted.message);
  assert.deepEqual(granted.abiGrant, {
    applied: true,
    maxInputBytes: WASM32_BROWSER_PROFILE.maxInputBytes,
    functions: [{ funcIndex: null, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] }],
  });

  // Negative: with the grant off, an address only the grant would bound is refused.
  const refused = verifyWasmLeaf(loadAtLen, { ...browser, grantLeafAbiBounds: false });
  assert.equal(refused.ok, false);
  assert.equal(refused.code, "memory-out-of-bounds");
  assert.deepEqual(refused.abiGrant, { applied: false, maxInputBytes: null, functions: [] });

  // Positive: the masked length verifies with the grant off, and the report says nothing was granted.
  const selfBounded = verifyWasmLeaf(maskedLoadAtLen, { ...browser, grantLeafAbiBounds: false });
  assert.equal(selfBounded.ok, true, selfBounded.message);
  assert.equal(selfBounded.abiGrant.applied, false);
  assert.equal(selfBounded.abiGrant.maxInputBytes, null);

  // Negative: a single-parameter signature never receives the grant, so no report claims one.
  const oneParam = verifyWasmLeaf([0x00, 0x20, 0x00, 0x41, 0x07, 0x71, 0x2d, 0x00, 0x00, 0x0b], {
    ...browser,
    signature: { params: ["i32"], results: ["i32"] },
  });
  assert.equal(oneParam.ok, true, oneParam.message);
  assert.deepEqual(oneParam.abiGrant, { applied: false, maxInputBytes: null, functions: [] });
  const oneParamBlind = verifyWasmLeaf([0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b], {
    ...browser,
    signature: { params: ["i32"], results: ["i32"] },
  });
  assert.equal(oneParamBlind.code, "memory-out-of-bounds");

  // Module form: the grant is reported for the entry point that received it, and only that one.
  const ptrLenModule = wasm(
    sec(1, [0x01, ...funcType([I32, I32], [I32])]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, 0x01, 0x66, 0x00, 0x00]),
    sec(10, [0x01, ...codeBody([], [0x20, 0x01, 0x2d, 0x00, 0x00])]),
  );
  const moduleGranted = verifyWasmModuleLeaf(ptrLenModule, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(moduleGranted.ok, true, moduleGranted.message);
  assert.deepEqual(moduleGranted.abiGrant, {
    applied: true,
    maxInputBytes: WASM32_BROWSER_PROFILE.maxInputBytes,
    functions: [{ funcIndex: 0, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] }],
  });
  const moduleRefused = verifyWasmModuleLeaf(ptrLenModule, {
    profile: WASM32_BROWSER_PROFILE,
    grantLeafAbiBounds: false,
  });
  assert.equal(moduleRefused.ok, false);
  assert.equal(moduleRefused.code, "memory-out-of-bounds");
  assert.equal(moduleRefused.abiGrant.applied, false);
});

test("zero verify-wasm-leaf reports the leaf ABI grant and --no-abi-grant refuses what only the grant bounds", () => {
  const blind = "00 20 01 2d 00 00 0b";
  const masked = "00 20 01 41 07 71 2d 00 00 0b";
  const args = ["--target", "wasm32-browser", "--memory-pages", "1", "--memory-subregions", "buf:0:8192:read", "--json"];

  const granted = runCli(["verify-wasm-leaf", "--hex", blind, ...args]);
  assert.equal(granted.status, 0, granted.stdout + granted.stderr);
  const grantedBody = JSON.parse(granted.stdout) as { ok: boolean; abiGrant: { applied: boolean; maxInputBytes: number | null; functions: unknown } };
  assert.equal(grantedBody.ok, true);
  assert.equal(grantedBody.abiGrant.applied, true);
  assert.equal(grantedBody.abiGrant.maxInputBytes, 4096);
  assert.deepEqual(grantedBody.abiGrant.functions, [
    { funcIndex: null, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] },
  ]);

  const refused = runCli(["verify-wasm-leaf", "--hex", blind, "--no-abi-grant", ...args]);
  assert.equal(refused.status, 1, refused.stdout + refused.stderr);
  const refusedBody = JSON.parse(refused.stdout) as { ok: boolean; code: string; abiGrant: { applied: boolean; functions: unknown } };
  assert.equal(refusedBody.ok, false);
  assert.equal(refusedBody.code, "memory-out-of-bounds");
  assert.equal(refusedBody.abiGrant.applied, false);
  assert.deepEqual(refusedBody.abiGrant.functions, []);

  const maskedOk = runCli(["verify-wasm-leaf", "--hex", masked, "--no-abi-grant", ...args]);
  assert.equal(maskedOk.status, 0, maskedOk.stdout + maskedOk.stderr);
  assert.equal((JSON.parse(maskedOk.stdout) as { abiGrant: { applied: boolean } }).abiGrant.applied, false);

  // Module form through the CLI: same module, same two answers.
  const dir = fresh();
  try {
    const wasmPath = join(dir, "ptrlen.wasm");
    writeFileSync(
      wasmPath,
      Buffer.from(
        wasm(
          sec(1, [0x01, ...funcType([I32, I32], [I32])]),
          sec(3, [0x01, 0x00]),
          sec(5, [0x01, 0x01, 0x01, 0x01]),
          sec(7, [0x01, 0x01, 0x66, 0x00, 0x00]),
          sec(10, [0x01, ...codeBody([], [0x20, 0x01, 0x2d, 0x00, 0x00])]),
        ),
      ),
    );
    const modGranted = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-browser", "--json"]);
    assert.equal(modGranted.status, 0, modGranted.stdout + modGranted.stderr);
    const modBody = JSON.parse(modGranted.stdout) as { abiGrant: { applied: boolean; functions: { funcIndex: number }[] } };
    assert.equal(modBody.abiGrant.applied, true);
    assert.deepEqual(modBody.abiGrant.functions.map((fn) => fn.funcIndex), [0]);

    const modRefused = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-browser", "--no-abi-grant", "--json"]);
    assert.equal(modRefused.status, 1, modRefused.stdout + modRefused.stderr);
    assert.equal((JSON.parse(modRefused.stdout) as { code: string }).code, "memory-out-of-bounds");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // A flag the command does not read is still a usage error.
  const typo = runCli(["verify-wasm-leaf", "--hex", blind, "--no-abi-grants"]);
  assert.equal(typo.status, 2);

  // The scoped form refuses the same typo instead of silently running the check.
  const scopedTypo = runCli([
    "--experimental=hex-index",
    "verify-wasm-leaf",
    "--hex",
    blind,
    "--scope",
    "0x0..0x4",
    "--no-abi-grants",
  ]);
  assert.equal(scopedTypo.status, 2);
  assert.match(scopedTypo.stderr, /verify-wasm-leaf has no flag --no-abi-grants/);
});

test("--file bodies report funcIndex null for the grant, refuse it with --no-abi-grant, and pass when self-bounded", () => {
  const target = ["--target", "wasm32-browser", "--memory-pages", "1", "--json"];

  const granted = runCli(["verify-wasm-leaf", "--file", "test/fixtures/wasm/ptr-len-read.hex", ...target]);
  assert.equal(granted.status, 0, granted.stdout + granted.stderr);
  const grantedBody = JSON.parse(granted.stdout) as {
    abiGrant: { applied: boolean; maxInputBytes: number | null; functions: unknown };
  };
  assert.equal(grantedBody.abiGrant.applied, true);
  assert.equal(grantedBody.abiGrant.maxInputBytes, 4096);
  // A body has no module around it, so the grant names no index.
  assert.deepEqual(grantedBody.abiGrant.functions, [
    { funcIndex: null, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] },
  ]);

  const refused = runCli(["verify-wasm-leaf", "--file", "test/fixtures/wasm/ptr-len-read.hex", "--no-abi-grant", ...target]);
  assert.equal(refused.status, 1, refused.stdout + refused.stderr);
  const refusedBody = JSON.parse(refused.stdout) as { code: string; abiGrant: unknown };
  assert.equal(refusedBody.code, "memory-out-of-bounds");
  assert.deepEqual(refusedBody.abiGrant, { applied: false, maxInputBytes: null, functions: [] });

  const selfBounded = runCli([
    "verify-wasm-leaf",
    "--file",
    "test/fixtures/wasm/ptr-len-read-masked.hex",
    "--no-abi-grant",
    ...target,
  ]);
  assert.equal(selfBounded.status, 0, selfBounded.stdout + selfBounded.stderr);
  assert.equal((JSON.parse(selfBounded.stdout) as { abiGrant: { applied: boolean } }).abiGrant.applied, false);
});

test("--func names the wasm32 or wasm64 entry that receives the grant, and a second export gets none", () => {
  const I64 = 0x7e;
  // wasm32: two uncalled exports, so both are entry points and both receive the grant.
  const twoExports32 = wasm(
    sec(1, [0x01, ...funcType([I32, I32], [I32])]),
    sec(3, [0x02, 0x00, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x02, 0x01, 0x61, 0x00, 0x00, 0x01, 0x62, 0x00, 0x01]),
    sec(10, [
      0x02,
      ...codeBody([], [0x20, 0x01, 0x2d, 0x00, 0x00]),
      ...codeBody([], [0x20, 0x01, 0x41, 0x07, 0x71, 0x2d, 0x00, 0x00]),
    ]),
  );
  const both = verifyWasmModuleLeaf(twoExports32, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(both.ok, true, both.message);
  assert.deepEqual(both.abiGrant.functions.map((fn) => fn.funcIndex), [0, 1]);

  const onlyA = verifyWasmModuleLeaf(twoExports32, { profile: WASM32_BROWSER_PROFILE, funcSelector: "a" });
  assert.equal(onlyA.ok, true, onlyA.message);
  assert.deepEqual(onlyA.abiGrant.functions.map((fn) => fn.funcIndex), [0]);

  const onlyB = verifyWasmModuleLeaf(twoExports32, { profile: WASM32_BROWSER_PROFILE, funcSelector: "b" });
  assert.equal(onlyB.ok, true, onlyB.message);
  assert.deepEqual(onlyB.abiGrant.functions.map((fn) => fn.funcIndex), [1]);

  // wasm32 blind entry without the grant: the read is refused, and nothing is claimed as granted.
  const blindNoGrant = verifyWasmModuleLeaf(twoExports32, {
    profile: WASM32_BROWSER_PROFILE,
    funcSelector: "a",
    grantLeafAbiBounds: false,
  });
  assert.equal(blindNoGrant.ok, false);
  assert.equal(blindNoGrant.code, "memory-out-of-bounds");
  assert.deepEqual(blindNoGrant.abiGrant, { applied: false, maxInputBytes: null, functions: [] });

  // wasm64: two exports and no selector -> no entry point is chosen, so no grant is applied
  // and the blind `i64.load` at `len` is refused.
  const twoExports64 = wasm(
    sec(1, [0x01, ...funcType([I64, I64], [I64])]),
    sec(3, [0x02, 0x00, 0x00]),
    sec(5, [0x01, 0x05, 0x01, 0x01]),
    sec(7, [0x02, 0x01, 0x61, 0x00, 0x00, 0x01, 0x62, 0x00, 0x01]),
    sec(10, [
      0x02,
      ...codeBody([], [0x20, 0x01, 0x29, 0x03, 0x00]),
      ...codeBody([], [0x20, 0x01, 0x42, 0x07, 0x83, 0x29, 0x03, 0x00]),
    ]),
  );
  const noSelector64 = verifyWasmModuleLeaf(twoExports64, { profile: WASM64_LEAF_PROFILE });
  assert.equal(noSelector64.ok, false);
  assert.equal(noSelector64.code, "memory-out-of-bounds");
  assert.deepEqual(noSelector64.abiGrant, { applied: false, maxInputBytes: null, functions: [] });

  // wasm64: `--func a` is the single entry point, so only it receives the grant.
  const selected64 = verifyWasmModuleLeaf(twoExports64, { profile: WASM64_LEAF_PROFILE, funcSelector: "a" });
  assert.equal(selected64.ok, true, selected64.message);
  assert.deepEqual(selected64.abiGrant, {
    applied: true,
    maxInputBytes: WASM64_LEAF_PROFILE.maxInputBytes,
    functions: [{ funcIndex: 0, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] }],
  });

  const selected64NoGrant = verifyWasmModuleLeaf(twoExports64, {
    profile: WASM64_LEAF_PROFILE,
    funcSelector: "a",
    grantLeafAbiBounds: false,
  });
  assert.equal(selected64NoGrant.ok, false);
  assert.equal(selected64NoGrant.code, "memory-out-of-bounds");

  // wasm64 self-bounded: masking the length proves the bound, so the module passes without a grant.
  const selfBounded64 = verifyWasmModuleLeaf(twoExports64, {
    profile: WASM64_LEAF_PROFILE,
    funcSelector: "b",
    grantLeafAbiBounds: false,
  });
  assert.equal(selfBounded64.ok, true, selfBounded64.message);
  assert.equal(selfBounded64.abiGrant.applied, false);

  // CLI: the same selection through --wasm and --func.
  const dir = fresh();
  try {
    const wasm64Path = join(dir, "two-exports-64.wasm");
    writeFileSync(wasm64Path, Buffer.from(twoExports64));
    const cliSelected = runCli([
      "verify-wasm-leaf",
      "--wasm",
      wasm64Path,
      "--target",
      "wasm64-core",
      "--func",
      "a",
      "--json",
    ]);
    assert.equal(cliSelected.status, 0, cliSelected.stdout + cliSelected.stderr);
    const cliBody = JSON.parse(cliSelected.stdout) as { abiGrant: { applied: boolean; functions: { funcIndex: number }[] } };
    assert.equal(cliBody.abiGrant.applied, true);
    assert.deepEqual(cliBody.abiGrant.functions.map((fn) => fn.funcIndex), [0]);

    const cliNoSelector = runCli(["verify-wasm-leaf", "--wasm", wasm64Path, "--target", "wasm64-core", "--json"]);
    assert.equal(cliNoSelector.status, 1, cliNoSelector.stdout + cliNoSelector.stderr);
    assert.equal((JSON.parse(cliNoSelector.stdout) as { code: string }).code, "memory-out-of-bounds");

    const cliRefused = runCli([
      "verify-wasm-leaf",
      "--wasm",
      wasm64Path,
      "--target",
      "wasm64-core",
      "--func",
      "a",
      "--no-abi-grant",
      "--json",
    ]);
    assert.equal(cliRefused.status, 1, cliRefused.stdout + cliRefused.stderr);
    assert.deepEqual((JSON.parse(cliRefused.stdout) as { abiGrant: unknown }).abiGrant, {
      applied: false,
      maxInputBytes: null,
      functions: [],
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a function refused before its first pass records no grant, while earlier grants survive", () => {
  const overCap = WASM32_BROWSER_PROFILE.maxLocals + 1;
  const module = wasm(
    sec(1, [0x01, ...funcType([I32, I32], [I32])]),
    sec(3, [0x02, 0x00, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x02, 0x01, 0x61, 0x00, 0x00, 0x01, 0x62, 0x00, 0x01]),
    sec(10, [
      0x02,
      ...codeBody([], [0x20, 0x01]),
      ...codeBody([[overCap, I32]], [0x20, 0x01]),
    ]),
  );
  const refused = verifyWasmModuleLeaf(module, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(refused.ok, false);
  assert.equal(refused.code, "wasm-locals-limit");
  // Function 0 initialized the granted bounds before function 1 was refused; function 1 never did.
  assert.deepEqual(refused.abiGrant, {
    applied: true,
    maxInputBytes: WASM32_BROWSER_PROFILE.maxInputBytes,
    functions: [{ funcIndex: 0, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] }],
  });

  // A module whose only entry is refused before the first pass claims nothing.
  const single = wasm(
    sec(1, [0x01, ...funcType([I32, I32], [I32])]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x01, 0x01, 0x01]),
    sec(7, [0x01, 0x01, 0x61, 0x00, 0x00]),
    sec(10, [0x01, ...codeBody([[overCap, I32]], [0x20, 0x01])]),
  );
  const none = verifyWasmModuleLeaf(single, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(none.ok, false);
  assert.deepEqual(none.abiGrant, { applied: false, maxInputBytes: null, functions: [] });
});
