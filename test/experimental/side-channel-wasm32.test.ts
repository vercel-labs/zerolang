/**
 * Tests for WebAssembly (`wasm32`) side-channel proofs under `--experimental=prove`:
 *   - End-to-end `ct_memeq8-wasm32` proof (`PROVED`, `SIDE_CHANNEL_PROVED`, `FUNCTIONAL_PROVED`)
 *   - `wasm32-ct-v1` vs `wasm32-ct-strict-v1` (`select` on secret condition)
 *   - Constant-time refusals (`if`, `br_if`, `br_table`, secret load/store addr, `i32.div_u`, `f32.add`, `i32.clz`, secret `i32.shl` count)
 *   - Secret-erasure refusals (unzeroed local, unzeroed global, public return leak, uncovered writable memory)
 *   - Tier-2 linear-memory erasure SMT VCs (`pending`, `PROVED`, `REFUTED`)
 *   - `host_jit_erasure_unverified: true` receipt field and target/model mismatch checks
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  evaluateCasesJson,
  latencyTableWasm32Sha256,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  transferTablesWasm32Sha256,
  verifySideChannelWasm32,
  type Wasm32CtModelId,
} from "../../src/experimental/prove/index.ts";
import { ROOT, cli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const HAS_SOLVER = resolveSolver("auto").ok;

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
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

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function buildSingleFuncWasm(opts: {
  params: number[];
  results: number[];
  locals?: number[];
  globals?: number[][];
  body: number[];
}): number[] {
  const typeSec = section(1, [1, 0x60, opts.params.length, ...opts.params, opts.results.length, ...opts.results]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 1, 1, 1]);
  const globSec =
    opts.globals && opts.globals.length > 0
      ? section(6, [opts.globals.length, ...opts.globals.flat()])
      : [];
  const nameBytes = [0x66]; // "f"
  const expSec = section(7, [1, nameBytes.length, ...nameBytes, 0x00, 0]);
  const localDecls = opts.locals ?? [0];
  const fullBody = [...localDecls, ...opts.body, 0x0b];
  const codeSec = section(10, [1, ...uleb(fullBody.length), ...fullBody]);
  return [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...globSec, ...expSec, ...codeSec];
}

function checkWasmDirect(
  wasmBytes: readonly number[],
  specObj: unknown,
  model: Wasm32CtModelId = "wasm32-ct-v1",
) {
  const parsed = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) throw new Error("spec invalid");
  return verifySideChannelWasm32(wasmBytes, "f", parsed.spec, null, model);
}

// ============================================================================
// 1. End-to-end ct_memeq8-wasm32 CLI proofs
// ============================================================================

test("ct_memeq8-wasm32 spec evaluates concrete cases and passes --mode side-channel", () => {
  const specText = readFileSync(join(FIXTURES, "ct_memeq8-wasm32.spec.json"), "utf8");
  const casesText = readFileSync(join(FIXTURES, "ct_memeq8-wasm32.cases.json"), "utf8");
  const parsed = parseAndValidateSpec(specText, null);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const rep = evaluateCasesJson(parsed.spec, casesText);
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.equal(rep.passed, 3);
  }

  const r = runZero([
    "--experimental=prove", "prove",
    "--target", "wasm32",
    "--hex", join(FIXTURES, "ct_memeq8-wasm32.hex"),
    "--func", "ct_memeq8",
    "--spec", join(FIXTURES, "ct_memeq8-wasm32.spec.json"),
    "--mode", "side-channel",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "SIDE_CHANNEL_PROVED");
  assert.equal(obj.side_channel.model, "wasm32-ct-v1");
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");
  assert.equal(obj.side_channel.cpu_timing_mode_attested, false);
  assert.equal(obj.side_channel.host_jit_erasure_unverified, true);
  assert.notEqual(latencyTableWasm32Sha256("wasm32-ct-v1"), latencyTableWasm32Sha256("wasm32-ct-strict-v1"));
  assert.match(transferTablesWasm32Sha256(), /^sha256:[0-9a-f]{64}$/);
});

test("CLI: ct_memeq8-wasm32 discharges full functional + side-channel proof in one zero prove run", { skip: !HAS_SOLVER }, () => {
  const r = runZero([
    "--experimental=prove", "prove",
    "--target", "wasm32",
    "--hex", join(FIXTURES, "ct_memeq8-wasm32.hex"),
    "--func", "ct_memeq8",
    "--spec", join(FIXTURES, "ct_memeq8-wasm32.spec.json"),
    "--solver", "auto",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "PROVED");
  assert.equal(obj.side_channel.checked, true);
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");
  assert.equal(obj.side_channel.host_jit_erasure_unverified, true);

  // --mode functional reports FUNCTIONAL_PROVED without constant_time: true
  const rf = runZero([
    "--experimental=prove", "prove",
    "--target", "wasm32",
    "--hex", join(FIXTURES, "ct_memeq8-wasm32.hex"),
    "--func", "ct_memeq8",
    "--spec", join(FIXTURES, "ct_memeq8-wasm32.spec.json"),
    "--mode", "functional",
    "--solver", "auto",
  ]);
  assert.equal(rf.status, 0, rf.stdout + rf.stderr);
  const fobj = JSON.parse(rf.stdout);
  assert.equal(fobj.verdict, "FUNCTIONAL_PROVED");
  assert.equal(fobj.side_channel.checked, false);
  assert.equal(fobj.side_channel.skipped_by_mode, true);
});

test("CLI: target and --ct-model mismatches fail closed with exit 2", () => {
  const r1 = runZero([
    "--experimental=prove", "prove",
    "--target", "wasm32",
    "--hex", join(FIXTURES, "ct_memeq8-wasm32.hex"),
    "--func", "ct_memeq8",
    "--spec", join(FIXTURES, "ct_memeq8-wasm32.spec.json"),
    "--ct-model", "x86_64-doitm-v1",
  ]);
  assert.equal(r1.status, 2);

  const r2 = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "ct_memeq.hex"),
    "--contract", join(FIXTURES, "ct_memeq.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--ct-model", "wasm32-ct-v1",
  ]);
  assert.equal(r2.status, 2);
});

// ============================================================================
// 2. Constant-time & model-strictness tests
// ============================================================================

test("wasm32 constant-time: secret if, br_if, br_table, load addr, div_u, f32.add, clz, and secret shl count refused", () => {
  const ptrSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 }],
    returns: [{ name: "r", sort: "u32" }],
    secrets: { params: [{ name: "p", scope: "pointee" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // 1. Secret `if` condition: local.get 0; i32.load8_u; if (i32) i32.const 1 else i32.const 0 end
  const secretIf = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x2d, 0x00, 0x00, 0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x00, 0x0b],
  });
  const rIf = checkWasmDirect(secretIf, ptrSpec);
  assert.equal(rIf.ok, false);
  if (!rIf.ok) assert.equal(rIf.code, "ct-secret-branch");

  // 2. Secret `br_if`: block (i32) i32.const 1; local.get 0; i32.load8_u; br_if 0; drop; i32.const 0; end
  const secretBrIf = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x02, 0x7f, 0x41, 0x01, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0d, 0x00, 0x1a, 0x41, 0x00, 0x0b],
  });
  const rBrIf = checkWasmDirect(secretBrIf, ptrSpec);
  assert.equal(rBrIf.ok, false);
  if (!rBrIf.ok) assert.equal(rBrIf.code, "ct-secret-branch");

  // 3. Secret `br_table`: block; block; local.get 0; i32.load8_u; br_table [0] 1; end; end; i32.const 0
  const secretBrTable = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x02, 0x40, 0x02, 0x40, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x0b, 0x41, 0x00],
  });
  const rBrTab = checkWasmDirect(secretBrTable, ptrSpec);
  assert.equal(rBrTab.ok, false);
  if (!rBrTab.ok) assert.equal(rBrTab.code, "ct-secret-indirect-branch");

  // 4. Secret memory address: local.get 0; i32.load8_u; i32.load8_u
  const secretAddr = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x2d, 0x00, 0x00, 0x2d, 0x00, 0x00],
  });
  const rAddr = checkWasmDirect(secretAddr, ptrSpec);
  assert.equal(rAddr.ok, false);
  if (!rAddr.ok) assert.equal(rAddr.code, "ct-secret-mem-addr");

  // 5. Variable-latency `i32.div_u`: local.get 0; i32.load8_u; i32.const 3; i32.div_u
  const secretDiv = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x2d, 0x00, 0x00, 0x41, 0x03, 0x6e],
  });
  const rDiv = checkWasmDirect(secretDiv, ptrSpec);
  assert.equal(rDiv.ok, false);
  if (!rDiv.ok) assert.equal(rDiv.code, "ct-secret-var-latency");

  // 6. Variable-latency `i32.clz`: local.get 0; i32.load8_u; i32.clz
  const secretClz = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x2d, 0x00, 0x00, 0x67],
  });
  const rClz = checkWasmDirect(secretClz, ptrSpec);
  assert.equal(rClz.ok, false);
  if (!rClz.ok) assert.equal(rClz.code, "ct-secret-var-latency");

  // 7. Secret shift count `i32.shl`: i32.const 1; local.get 0; i32.load8_u; i32.shl
  const secretShl = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x41, 0x01, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x74],
  });
  const rShl = checkWasmDirect(secretShl, ptrSpec);
  assert.equal(rShl.ok, false);
  if (!rShl.ok) assert.equal(rShl.code, "ct-secret-var-latency");

  // 8. Secret `select`: allowed under wasm32-ct-v1, refused under wasm32-ct-strict-v1
  // i32.const 10; i32.const 20; local.get 0; i32.load8_u; select
  const secretSelect = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x41, 0x0a, 0x41, 0x14, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x1b],
  });
  const rSelPermissive = checkWasmDirect(secretSelect, ptrSpec, "wasm32-ct-v1");
  assert.equal(rSelPermissive.ok, true, rSelPermissive.ok ? "" : rSelPermissive.message);
  const rSelStrict = checkWasmDirect(secretSelect, ptrSpec, "wasm32-ct-strict-v1");
  assert.equal(rSelStrict.ok, false);
  if (!rSelStrict.ok) assert.equal(rSelStrict.code, "ct-secret-var-latency");
});

// ============================================================================
// 3. Secret-erasure tests (locals, globals, public return, Tier-2 memory VC)
// ============================================================================

test("wasm32 erasure: unzeroed local, unzeroed global, and public return leak are refused", () => {
  const pubSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 }],
    returns: [{ name: "r", sort: "u32" }],
    secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // 1. Unzeroed local1: local.get 0; i32.load8_u; local.set 1; i32.const 0
  const dirtyLocal = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f], locals: [1, 1, 0x7f],
    body: [0x20, 0x00, 0x2d, 0x00, 0x00, 0x21, 0x01, 0x41, 0x00],
  });
  const rLoc = checkWasmDirect(dirtyLocal, pubSpec);
  assert.equal(rLoc.ok, false);
  if (!rLoc.ok) {
    assert.equal(rLoc.code, "ct-secret-reg-not-erased");
    assert.equal(rLoc.detail, "local1");
  }

  // 2. Unzeroed global0: local.get 0; i32.load8_u; global.set 0; i32.const 0
  const dirtyGlobal = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    globals: [[0x7f, 0x01, 0x41, 0x00, 0x0b]], // (mut i32) = 0
    body: [0x20, 0x00, 0x2d, 0x00, 0x00, 0x24, 0x00, 0x41, 0x00],
  });
  const rGlob = checkWasmDirect(dirtyGlobal, pubSpec);
  assert.equal(rGlob.ok, false);
  if (!rGlob.ok) {
    assert.equal(rGlob.code, "ct-secret-reg-not-erased");
    assert.equal(rGlob.detail, "global0");
  }

  // 3. Public return leak: local.get 0; i32.load8_u (return declared public)
  const leakRet = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x2d, 0x00, 0x00],
  });
  const rRet = checkWasmDirect(leakRet, pubSpec);
  assert.equal(rRet.ok, false);
  if (!rRet.ok) assert.equal(rRet.code, "ct-secret-return-leak");

  // 4. Floating-point f32.add on secret memory refused with ct-secret-var-latency
  const fpWasm = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x2a, 0x00, 0x00, 0x43, 0x00, 0x00, 0x80, 0x3f, 0x92, 0x1a, 0x41, 0x00],
  });
  const rFp = checkWasmDirect(fpWasm, pubSpec);
  assert.equal(rFp.ok, false);
  if (!rFp.ok) assert.equal(rFp.code, "ct-secret-var-latency");

  // 5. Writable secret memory not covered by outputs or erase.memory (even with ~4 GiB fixed_span: no OOM)
  const rwSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 0xfffffff0 }],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: 16, classification: "secret" }],
      erase: { memory: [] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const noopWasm = buildSingleFuncWasm({ params: [0x7f], results: [0x7f], body: [0x41, 0x00] });
  const t0 = Date.now();
  const rHuge = checkWasmDirect(noopWasm, rwSpec);
  const elapsed = Date.now() - t0;
  assert.equal(rHuge.ok, false);
  if (!rHuge.ok) assert.equal(rHuge.code, "ct-secret-mem-not-erased");
  assert.ok(elapsed < 2000, `huge span check took ${String(elapsed)} ms`);
});

test("wasm32 loops: constant-time loop passes and early-exit secret br_if inside loop fails", () => {
  const loopSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 }],
    returns: [{ name: "acc", sort: "u32" }],
    secrets: { params: [{ name: "p", scope: "pointee" }], returns: [{ name: "acc", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // Constant-time loop over public i = 0..7 accumulating XOR into local2, then erasing local2
  // locals: local1 (i: i32), local2 (acc: i32)
  const ctLoop = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f], locals: [1, 2, 0x7f],
    body: [
      0x03, 0x40,                               // loop
        0x20, 0x00, 0x20, 0x01, 0x6a,           // p + i
        0x2d, 0x00, 0x00,                       // i32.load8_u
        0x20, 0x02, 0x73, 0x21, 0x02,           // acc ^= byte
        0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, // i = i + 1
        0x41, 0x08, 0x49, 0x0d, 0x00,           // br_if 0 (i < 8, public!)
      0x0b,                                     // end loop
      0x20, 0x02,                               // push acc
      0x41, 0x00, 0x21, 0x02,                   // erase local2
    ],
  });
  const rOk = checkWasmDirect(ctLoop, loopSpec);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);

  // Early-exit loop: br_if 1 on secret byte != 0
  const badLoop = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f], locals: [1, 2, 0x7f],
    body: [
      0x02, 0x40,                               // block
      0x03, 0x40,                               // loop
        0x20, 0x00, 0x20, 0x01, 0x6a,
        0x2d, 0x00, 0x00,
        0x0d, 0x01,                             // br_if 1 (secret!)
        0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01,
        0x41, 0x08, 0x49, 0x0d, 0x00,
      0x0b,
      0x0b,
      0x41, 0x00,
    ],
  });
  const rBad = checkWasmDirect(badLoop, loopSpec);
  assert.equal(rBad.ok, false);
  if (!rBad.ok) assert.equal(rBad.code, "ct-secret-branch");
});

test("wasm32 Tier-2 linear-memory erasure VC: --solver none pending, full 8B wipe PROVED, 4B wipe REFUTED", { skip: !HAS_SOLVER }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-tier2-"));
  try {
    // Public bounds guard: if (buf > 65528) return 1;
    const guard = [0x20, 0x00, 0x41, 0xf8, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b];
    // Full 8B wipe: guard; local.get 0; i64.const 0; i64.store align=0 off=0; i32.const 0
    const goodWasm = buildSingleFuncWasm({
      params: [0x7f], results: [0x7f],
      body: [...guard, 0x20, 0x00, 0x42, 0x00, 0x37, 0x00, 0x00, 0x41, 0x00],
    });
    // Partial 4B wipe: guard; local.get 0; i32.const 0; i32.store align=0 off=0; i32.const 0
    const badWasm = buildSingleFuncWasm({
      params: [0x7f], results: [0x7f],
      body: [...guard, 0x20, 0x00, 0x41, 0x00, 0x36, 0x00, 0x00, 0x41, 0x00],
    });

    const spec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 8 }] },
      },
      requires: [{ op: "ule", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 65528 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u32", v: 0 } }],
    };

    const goodPath = join(dir, "good.wasm");
    const badPath = join(dir, "bad.wasm");
    const specPath = join(dir, "wipe.spec.json");
    writeFileSync(goodPath, Buffer.from(goodWasm));
    writeFileSync(badPath, Buffer.from(badWasm));
    writeFileSync(specPath, JSON.stringify(spec, null, 2));

    const rEmit = runZero(["--experimental=prove", "prove", "--target", "wasm32", "--wasm", goodPath, "--func", "f", "--spec", specPath, "--solver", "none"]);
    assert.equal(rEmit.status, 1, rEmit.stdout + rEmit.stderr);
    const emitObj = JSON.parse(rEmit.stdout);
    assert.equal(emitObj.ok, false);
    assert.equal(emitObj.verdict, "UNPROVED");
    assert.equal(emitObj.code, "prove-no-solver");
    assert.equal(emitObj.side_channel.secret_erasure, "pending");

    const rGood = runZero(["--experimental=prove", "prove", "--target", "wasm32", "--wasm", goodPath, "--func", "f", "--spec", specPath, "--solver", "auto"]);
    assert.equal(rGood.status, 0, rGood.stdout + rGood.stderr);
    const goodObj = JSON.parse(rGood.stdout);
    assert.equal(goodObj.verdict, "PROVED");
    assert.equal(goodObj.side_channel.secret_erasure, "proved");
    assert.equal(goodObj.side_channel.host_jit_erasure_unverified, true);

    const rBad = runZero(["--experimental=prove", "prove", "--target", "wasm32", "--wasm", badPath, "--func", "f", "--spec", specPath, "--solver", "auto"]);
    assert.equal(rBad.status, 1, rBad.stdout + rBad.stderr);
    const badObj = JSON.parse(rBad.stdout);
    assert.equal(badObj.verdict, "REFUTED");
    assert.equal(badObj.side_channel.secret_erasure, "failed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. Security regressions: shared ProofHints bindings, arbitrary linear-memory
//    secret stores, and structured-branch operand-stack unwinding
// ============================================================================

test("security regression: wasm32 taint seeding honors ProofHints reg_bindings (reordered params)", () => {
  const specObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "sec", kind: "int", sort: "u32" },
      { name: "pub", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "out", sort: "u32" }],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "out", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const parsedSpec = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(parsedSpec.ok, true);
  if (!parsedSpec.ok) return;

  // Hints bind `sec` -> local1 and `pub` -> local0 (reordered from spec.params order!)
  const parsedHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { sec: "local1", pub: "local0" },
      ret_bindings: { out: "ret0" },
      invariants: [],
    }),
    parsedSpec.spec,
  );
  assert.equal(parsedHints.ok, true);
  if (!parsedHints.ok) return;

  // Negative: branches on local1 (the real secret per hints!), erases local0, returns 0 -> MUST refuse ct-secret-branch
  // local.get 1; if (i32) i32.const 1 else i32.const 0 end; i32.const 0; local.set 0; i32.const 0; local.set 1
  const branchOnLocal1 = buildSingleFuncWasm({
    params: [0x7f, 0x7f], results: [0x7f],
    body: [
      0x20, 0x01, 0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x00, 0x0b,
      0x41, 0x00, 0x21, 0x00,
      0x41, 0x00, 0x21, 0x01,
    ],
  });
  const rBad = verifySideChannelWasm32(branchOnLocal1, "f", parsedSpec.spec, parsedHints.hints, "wasm32-ct-v1");
  assert.equal(rBad.ok, false);
  if (!rBad.ok) assert.equal(rBad.code, "ct-secret-branch");

  // Positive: branches on local0 (public per hints!), erases local1 (secret), returns public result -> passes
  const branchOnLocal0 = buildSingleFuncWasm({
    params: [0x7f, 0x7f], results: [0x7f],
    body: [
      0x20, 0x00, 0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x00, 0x0b,
      0x41, 0x00, 0x21, 0x01,
    ],
  });
  const rOk = verifySideChannelWasm32(branchOnLocal0, "f", parsedSpec.spec, parsedHints.hints, "wasm32-ct-v1");
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("security regression: secret store to unauthorized linear-memory address is refused; authorized output store passes", () => {
  // 1. No writable pointer parameter, routine stores secret scalar into linear memory at constant address 1024
  const scalarSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "sec", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  // i32.const 1024; local.get 0; i32.store; i32.const 0; local.set 0; i32.const 0
  const leakToMem = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x41, 0x80, 0x08, 0x20, 0x00, 0x36, 0x00, 0x00, 0x41, 0x00, 0x21, 0x00, 0x41, 0x00],
  });
  const rNoParam = checkWasmDirect(leakToMem, scalarSpec);
  assert.equal(rNoParam.ok, false);
  if (!rNoParam.ok) assert.equal(rNoParam.code, "ct-secret-mem-not-erased");

  // 2. Routine HAS a declared writable output param `out[0..4)` yet ALSO stores secret to unauthorized address 1024
  const outSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "out", kind: "ptr", elem: "u8", access: "write", fixed_span: 4 },
      { name: "sec", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      outputs: [{ ptr: "out", off_bytes: 0, len_bytes: 4, classification: "secret" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  // Store to out[0] AND unauthorized store to 1024; erase local1; return 0
  const leakOutsideOut = buildSingleFuncWasm({
    params: [0x7f, 0x7f], results: [0x7f],
    body: [
      0x20, 0x00, 0x20, 0x01, 0x36, 0x00, 0x00,
      0x41, 0x80, 0x08, 0x20, 0x01, 0x36, 0x00, 0x00,
      0x41, 0x00, 0x21, 0x01, 0x41, 0x00,
    ],
  });
  const rOutside = checkWasmDirect(leakOutsideOut, outSpec);
  assert.equal(rOutside.ok, false);
  if (!rOutside.ok) assert.equal(rOutside.code, "ct-secret-mem-not-erased");

  // 3. Positive: stores secret ONLY into authorized `out[0..4)`, erases local1, returns 0 -> passes!
  const authorizedStore = buildSingleFuncWasm({
    params: [0x7f, 0x7f], results: [0x7f],
    body: [
      0x20, 0x00, 0x20, 0x01, 0x36, 0x00, 0x00,
      0x41, 0x00, 0x21, 0x01, 0x41, 0x00,
    ],
  });
  const rAuth = checkWasmDirect(authorizedStore, outSpec);
  assert.equal(rAuth.ok, true, rAuth.ok ? "" : rAuth.message);
});

test("security regression: structured branch (br) unwinds operand stack so discarded public values cannot mask secret br_if", () => {
  const specObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "sec", kind: "int", sort: "u32" },
      { name: "pub", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // Negative: pushes secret, enters empty block, pushes public 0 and executes `br 0` (which MUST unwind & discard 0!),
  // then `br_if 0` branches on the underlying secret -> MUST fail with ct-secret-branch!
  // block (empty)
  //   local.get 0        ;; secret
  //   block (empty)
  //     i32.const 0      ;; public (discarded by br 0!)
  //     br 0
  //   end
  //   br_if 0            ;; real condition is secret!
  // end
  // i32.const 0; local.set 0; i32.const 0
  const maskedSecretBranch = buildSingleFuncWasm({
    params: [0x7f, 0x7f], results: [0x7f],
    body: [
      0x02, 0x40,
        0x20, 0x00,
        0x02, 0x40,
          0x41, 0x00,
          0x0c, 0x00,
        0x0b,
        0x0d, 0x00,
      0x0b,
      0x41, 0x00, 0x21, 0x00,
      0x41, 0x00,
    ],
  });
  const rBad = checkWasmDirect(maskedSecretBranch, specObj);
  assert.equal(rBad.ok, false);
  if (!rBad.ok) assert.equal(rBad.code, "ct-secret-branch");

  // Positive: pushes public `local.get 1`, enters empty block, pushes secret `local.get 0` and unwinds via `br 0`
  // (discarding the secret!), then `br_if 0` branches on the underlying public value, erases local0, returns 0 -> passes!
  const unwoundPublicBranch = buildSingleFuncWasm({
    params: [0x7f, 0x7f], results: [0x7f],
    body: [
      0x02, 0x40,
        0x20, 0x01,
        0x02, 0x40,
          0x20, 0x00,
          0x0c, 0x00,
        0x0b,
        0x0d, 0x00,
      0x0b,
      0x41, 0x00, 0x21, 0x00,
      0x41, 0x00,
    ],
  });
  const rOk = checkWasmDirect(unwoundPublicBranch, specObj);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("security regression: dual span_param + fixed_span is rejected and canonical spanExpr takes precedence", () => {
  // 1. Spec setting both `span_param` and `fixed_span: 0` is refused fail-closed by schema validation
  const dualSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len", fixed_span: 0 },
      { name: "len", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      erase: { memory: [] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const parsedDual = parseAndValidateSpec(JSON.stringify(dualSpec), null);
  assert.equal(parsedDual.ok, false);
  if (!parsedDual.ok) assert.equal(parsedDual.code, "spec-invalid");

  // 2. Defense-in-depth: even a programmatically constructed RoutineSpec with both `spanParam` and `fixedSpan: 0`
  // MUST NOT treat the buffer as empty and accept a no-op routine
  const cleanDynamicSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len" },
      { name: "len", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      erase: { memory: [] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const parsedDyn = parseAndValidateSpec(JSON.stringify(cleanDynamicSpec), null);
  assert.equal(parsedDyn.ok, true);
  if (!parsedDyn.ok) return;
  const tamperedSpec = {
    ...parsedDyn.spec,
    params: parsedDyn.spec.params.map((p) => (p.kind === "ptr" && p.name === "buf" ? { ...p, fixedSpan: 0 } : p)),
  };
  const noopWasm = buildSingleFuncWasm({ params: [0x7f, 0x7f], results: [0x7f], body: [0x41, 0x00] });
  const rTampered = verifySideChannelWasm32(noopWasm, "f", tamperedSpec, null, "wasm32-ct-v1");
  assert.equal(rTampered.ok, false);
  if (!rTampered.ok) assert.equal(rTampered.code, "ct-secret-mem-not-erased");

  // 3. Positive: dynamic span properly covered by `secrets.outputs` passes
  const coveredDynSpec = {
    ...cleanDynamicSpec,
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: "len", classification: "secret" }],
      erase: { memory: [] },
    },
  };
  const rCov = checkWasmDirect(noopWasm, coveredDynSpec);
  assert.equal(rCov.ok, true, rCov.ok ? "" : rCov.message);
});

test("security regression: wasm32 return classification uses validated retBindings and fails closed on omitted return", () => {
  // 1. Omitted spec.returns on a non-void i32 wasm function returning secret -> MUST fail closed
  const noRetSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "sec", kind: "int", sort: "u32" }],
    returns: [],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  // local.get 0; i32.const 0; local.set 0 (leaves secret on stack as ret0!)
  const retSecretWasm = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f],
    body: [0x20, 0x00, 0x41, 0x00, 0x21, 0x00],
  });
  const rOmitted = checkWasmDirect(retSecretWasm, noRetSpec);
  assert.equal(rOmitted.ok, false);
  if (!rOmitted.ok) assert.equal(rOmitted.code, "ct-binding-mismatch");

  // 2. Reordered ret_bindings: spec.returns[0] (`shadow`) is classified `secret` and bound to `local1`,
  // while spec.returns[1] (`pub_out`) is classified `public` and bound to `ret0`.
  // Returning secret on `ret0` MUST fail with `ct-secret-return-leak`!
  const reorderedRetSpec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "sec", kind: "int", sort: "u32" }],
    returns: [
      { name: "shadow", sort: "u32" },
      { name: "pub_out", sort: "u32" },
    ],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [
        { name: "shadow", classification: "secret" },
        { name: "pub_out", classification: "public" },
      ],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const parsedReorder = parseAndValidateSpec(JSON.stringify(reorderedRetSpec), null);
  assert.equal(parsedReorder.ok, true);
  if (!parsedReorder.ok) return;
  const reorderHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { sec: "local0" },
      ret_bindings: { shadow: "local1", pub_out: "ret0" },
      invariants: [],
    }),
    parsedReorder.spec,
  );
  assert.equal(reorderHints.ok, true);
  if (!reorderHints.ok) return;

  const leakRet0Wasm = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f], locals: [1, 1, 0x7f],
    body: [0x20, 0x00, 0x41, 0x00, 0x21, 0x00],
  });
  const rLeak = verifySideChannelWasm32(leakRet0Wasm, "f", parsedReorder.spec, reorderHints.hints, "wasm32-ct-v1");
  assert.equal(rLeak.ok, false);
  if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");

  // Positive: erasing local0 and returning public 0 on `ret0` passes under the same reordered bindings
  const cleanRet0Wasm = buildSingleFuncWasm({
    params: [0x7f], results: [0x7f], locals: [1, 1, 0x7f],
    body: [0x41, 0x00, 0x21, 0x00, 0x41, 0x00],
  });
  const rClean = verifySideChannelWasm32(cleanRet0Wasm, "f", parsedReorder.spec, reorderHints.hints, "wasm32-ct-v1");
  assert.equal(rClean.ok, true, rClean.ok ? "" : rClean.message);
});

test("security regression: ambiguous numeric wasm32 export name is refused by both taint checker and CLI", () => {
  // Build a 2-function module:
  //   func 0 ("clean"): erases local0, returns 0 (constant-time)
  //   func 1 (exported as "0"!): branches on secret local0 (NOT constant-time!)
  const typeSec = section(1, [1, 0x60, 1, 0x7f, 1, 0x7f]);
  const funcSec = section(3, [2, 0, 0]);
  const memSec = section(5, [1, 1, 1, 1]);
  // Exports: "clean" -> func 0, "0" -> func 1
  const expSec = section(7, [
    2,
    5, 0x63, 0x6c, 0x65, 0x61, 0x6e, 0x00, 0,
    1, 0x30, 0x00, 1,
  ]);
  const body0 = [0, 0x41, 0x00, 0x21, 0x00, 0x41, 0x00, 0x0b];
  const body1 = [0, 0x20, 0x00, 0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x00, 0x0b, 0x41, 0x00, 0x21, 0x00, 0x0b];
  const codeSec = section(10, [2, ...uleb(body0.length), ...body0, ...uleb(body1.length), ...body1]);
  const ambigWasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec];

  const specObj = {
    schema: "zerolang-spec-v1",
    params: [{ name: "sec", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
  };
  const parsed = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  // Selecting "0" is ambiguous between export "0" (func 1) and numeric index 0 (func 0) -> MUST refuse!
  const rAmbig = verifySideChannelWasm32(ambigWasm, "0", parsed.spec, null, "wasm32-ct-v1");
  assert.equal(rAmbig.ok, false);
  if (!rAmbig.ok) assert.equal(rAmbig.code, "ct-binding-mismatch");

  // Positive: selecting unambiguous export "clean" (func 0) passes
  const rClean = verifySideChannelWasm32(ambigWasm, "clean", parsed.spec, null, "wasm32-ct-v1");
  assert.equal(rClean.ok, true, rClean.ok ? "" : rClean.message);

  // CLI check: --func 0 fails closed with prove-func-not-found (never proves func 1 using func 0's CT check)
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-ambig-"));
  try {
    const wPath = join(dir, "ambig.wasm");
    const sPath = join(dir, "s.spec.json");
    writeFileSync(wPath, Buffer.from(ambigWasm));
    writeFileSync(sPath, JSON.stringify(specObj, null, 2));
    const rCli = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wPath,
      "--func", "0",
      "--spec", sPath,
      "--mode", "side-channel",
    ]);
    assert.equal(rCli.status, 1, rCli.stdout + rCli.stderr);
    const obj = JSON.parse(rCli.stdout);
    assert.equal(obj.ok, false);
    assert.equal(obj.code, "prove-func-not-found");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
