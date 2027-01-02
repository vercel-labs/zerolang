/**
 * PR 5 tests for WebAssembly Threads & Atomics experimental SMT prover & constant-time verifier
 * (`vercel-labs/zerolang#670`):
 *   1. Exact pinned legacy CT SHA-256 digests (`wasm32-ct-v1`, `wasm32-ct-strict-v1`,
 *      `wasm64-ct-v1`, `wasm64-ct-strict-v1`, and both legacy transfer tables) remain unchanged.
 *   2. New `wasm32-threads-ct-v1` / `wasm64-threads-ct-v1` tables classify all 67 `0xfe` opcodes
 *      as `"variable"` with distinct digests; CT verifier refuses shared memory unconditionally
 *      (`ct-shared-memory-unsupported`), rejects secret addresses (`ct-secret-mem-addr`), rejects
 *      secret explicit operands and secret implicit old-memory values (`ct-secret-var-latency`),
 *      and certifies public atomics alongside secret non-atomic operations on unshared memory.
 *   3. Phase 1 `single-thread-atomics` SMT prover (`wasm32-threads-v1`, `wasm64-threads-v1`):
 *      - Proves atomic load/store/RMW/narrow-`cmpxchg` (`expected = 0x100` truncation), `notify -> 0`,
 *        and `atomic.fence` on unshared memory with real Z3.
 *      - Refutes buggy CAS and unaligned pointer access with concrete unweakened counterexamples.
 *      - Refutes reachable unshared `wait32` (immediate symbolic trap) and proves unreachable `wait32`.
 *      - Refuses shared-memory modules (`prove-shared-memory-unsupported`).
 *   4. Closed-key `zerolang-proof-receipt-v2` validation (`validateProveReportV2`) and warm-cache
 *      cross-context (`main` vs `worker`) and cross-model isolation.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

import {
  WASM_THREADS_ATOMIC_LATENCY_ROWS,
  emitWasm32ThreadsProofVcs,
  emitWasm64ThreadsProofVcs,
  latencyTableWasm32Sha256,
  lookupWasm32Latency,
  parseAndValidateSpec,
  transferTablesWasm32Sha256,
  validateProveReportV2,
  verifySideChannelWasm32Threads,
  verifySideChannelWasm64Threads,
} from "../../src/experimental/prove/index.ts";
import { runCli } from "../harness.ts";

const I32 = 0x7f;
const I64 = 0x7e;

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
  let v = n;
  while (true) {
    const b = v & 0x7f;
    v = Math.floor(v / 128);
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function sec(id: number, body: readonly number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

function utf8(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function makeWasmMod(opts: {
  memory64?: boolean;
  shared?: boolean;
  params: readonly number[];
  results: readonly number[];
  locals?: readonly [number, number][];
  body: readonly number[];
}): number[] {
  const is64 = opts.memory64 === true;
  const isShared = opts.shared === true;
  const flags = (is64 ? 0x04 : 0x00) | (isShared ? 0x02 : 0x00) | 0x01;
  const typeSec = sec(1, [
    1,
    0x60, ...uleb(opts.params.length), ...opts.params, ...uleb(opts.results.length), ...opts.results,
  ]);
  const funcSec = sec(3, [1, 0]);
  const memSec = sec(5, [1, flags, 1, 2]);
  const expSec = sec(7, [2, ...utf8("memory"), 0x02, 0, ...utf8("f"), 0x00, 0]);
  const locs = opts.locals ?? [];
  const locBytes: number[] = [...uleb(locs.length)];
  for (const [c, vt] of locs) locBytes.push(...uleb(c), vt);
  const bodyBytes = [...locBytes, ...opts.body, 0x0b];
  const codeSec = sec(10, [1, ...uleb(bodyBytes.length), ...bodyBytes]);
  return [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec];
}

test("legacy CT SHA-256 digests remain frozen bit-for-bit; new threads CT models classify all 67 0xfe ops as variable", () => {
  // Pinned legacy digests (from main baseline 0ecab3dd)
  assert.equal(
    latencyTableWasm32Sha256("wasm32-ct-v1"),
    "sha256:9ae8786dd5b5c506676f082f5511580a3efbc65cec119d25ba754871f9768e08",
  );
  assert.equal(
    latencyTableWasm32Sha256("wasm32-ct-strict-v1"),
    "sha256:42012d9e965a833dfa75f16653a2b234bbc0c3727c8c9ebea3a4a354244161bd",
  );
  assert.equal(
    latencyTableWasm32Sha256("wasm64-ct-v1"),
    "sha256:d98cb7d25c492ebe15aa2c9bb83fd057e1269cdd8c2f7b23a52f17a17b06aec9",
  );
  assert.equal(
    latencyTableWasm32Sha256("wasm64-ct-strict-v1"),
    "sha256:b535f93e0fdaedb2f5f162d7ba609e4fa2a4ab8ca5c9d7034abcc1d27c1e08fe",
  );
  assert.equal(
    transferTablesWasm32Sha256("wasm32-ct-v1"),
    "sha256:d9526b55335df8c97be93c1483d3ce93202a06aaa75bb18cb96e5923195abeee",
  );
  assert.equal(
    transferTablesWasm32Sha256("wasm64-ct-v1"),
    "sha256:45f7954a4e01f10768cf0d14533064aee40a166cde9346d4ecdbf1b513d98143",
  );

  // All 67 0xfe opcodes present in threads CT models as "variable", absent in legacy models
  assert.equal(WASM_THREADS_ATOMIC_LATENCY_ROWS.length, 67);
  for (const row of WASM_THREADS_ATOMIC_LATENCY_ROWS) {
    assert.equal(lookupWasm32Latency(row.mnemonic, "wasm32-ct-v1"), null);
    assert.equal(lookupWasm32Latency(row.mnemonic, "wasm64-ct-v1"), null);
    assert.equal(lookupWasm32Latency(row.mnemonic, "wasm32-threads-ct-v1"), "variable");
    assert.equal(lookupWasm32Latency(row.mnemonic, "wasm64-threads-ct-v1"), "variable");
  }
  assert.notEqual(latencyTableWasm32Sha256("wasm32-threads-ct-v1"), latencyTableWasm32Sha256("wasm32-ct-v1"));
  assert.notEqual(latencyTableWasm32Sha256("wasm64-threads-ct-v1"), latencyTableWasm32Sha256("wasm64-ct-v1"));
  assert.notEqual(transferTablesWasm32Sha256("wasm32-threads-ct-v1"), transferTablesWasm32Sha256("wasm32-ct-v1"));
  assert.notEqual(transferTablesWasm32Sha256("wasm64-threads-ct-v1"), transferTablesWasm32Sha256("wasm64-ct-v1"));
});

test("solver-free prover checks: VC emission, shared-memory refusal, and closed-key v2 receipt validation", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-prove-threads-emit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const mod32 = makeWasmMod({
    params: [I32],
    results: [I32],
    body: [0x20, 0, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, 0xfe, 0x03, 0x00],
  });
  const spec32Text = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "65500" } },
      { op: "eq", a: { op: "bitand", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "3" } }, b: { op: "lit", sort: "u32", v: "0" } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
  });
  const wasmPath = join(dir, "emit32.wasm");
  const specPath = join(dir, "emit32.spec.json");
  writeFileSync(wasmPath, Buffer.from(mod32));
  writeFileSync(specPath, spec32Text, "utf8");

  const rEmit = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", wasmPath,
    "--func", "f",
    "--spec", specPath,
    "--solver", "none",
    "--blocking-context", "worker",
  ]);
  assert.equal(rEmit.status, 1, rEmit.stdout + rEmit.stderr);
  assert.equal(validateProveReportV2(rEmit.stdout).ok, true);
  const rep = JSON.parse(rEmit.stdout) as Record<string, unknown>;
  assert.equal(rep.ok, false);
  assert.equal(rep.verdict, "UNPROVED");
  assert.equal(rep.code, "prove-no-solver");
  assert.equal(rep.lowering, "wasm32-threads-v1");
  assert.equal(rep.atomics_count, 2);
  assert.equal(rep.blocking_context, "worker");

  // Closed-key negative controls: missing threads attestation or threads field on legacy lowering
  const missing = { ...rep };
  delete missing.host_memory_model_unverified;
  assert.equal(validateProveReportV2(JSON.stringify(missing)).ok, false);

  const legacyExtra = { ...rep, lowering: "wasm32-v1", target: "wasm32" };
  assert.equal(validateProveReportV2(JSON.stringify(legacyExtra)).ok, false);

  // Shared memory strictly refused without needing Z3
  const sp32 = parseAndValidateSpec(spec32Text, null);
  assert.equal(sp32.ok, true);
  if (sp32.ok) {
    const shared32 = makeWasmMod({ shared: true, params: [I32], results: [I32], body: [0x20, 0] });
    const e32 = emitWasm32ThreadsProofVcs(shared32, "f", sp32.spec, null);
    assert.equal(e32.ok, false);
    if (!e32.ok) assert.equal(e32.code, "prove-shared-memory-unsupported");
  }
});

test(
  "SMT prover proves unshared atomics, narrow cmpxchg, unreachable wait; refutes buggy CAS, unaligned ptr, reachable wait; refuses shared memory",
  { skip: !HAS_Z3 },
  (t) => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-prove-threads-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // 1. Positive wasm32-threads: atomic store + rmw.add + narrow cmpxchg8_u (expected=0x100 truncates to 0!) + notify + fence
  // f(p: u32) -> u32:
  //   store32 [p] = 10; old = rmw.add [p], 5 (old=10, mem=15);
  //   store8 [p+4] = 0; cas = cmpxchg8_u [p+4], 0x100, 7 (matches 0 -> writes 7, returns 0);
  //   n = notify [p], 1 (-> 0); fence; return old + [p] + [p+4] + cas + n = 10 + 15 + 7 + 0 + 0 = 32
  const okMod32 = makeWasmMod({
    params: [I32],
    results: [I32],
    locals: [[1, I32]],
    body: [
      0x20, 0, 0x41, 10, 0xfe, 0x17, 0x02, 0x00, // i32.atomic.store [p] = 10
      0x20, 0, 0x41, 5, 0xfe, 0x1e, 0x02, 0x00, 0x21, 1, // local 1 = rmw.add [p], 5 -> 10
      0x20, 0, 0x41, 0, 0xfe, 0x19, 0x00, 0x04, // i32.atomic.store8 [p+4] = 0
      0x20, 0, 0x41, ...sleb(0x100), 0x41, 7, 0xfe, 0x4a, 0x00, 0x04, // cmpxchg8_u [p+4], 0x100, 7 -> 0, writes 7
      0x20, 1, 0x6a, // + old (10)
      0x20, 0, 0xfe, 0x10, 0x02, 0x00, 0x6a, // + [p] (15)
      0x20, 0, 0xfe, 0x12, 0x00, 0x04, 0x6a, // + [p+4] (7)
      0x20, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00, 0x6a, // + notify (0)
      0xfe, 0x03, 0x00, // atomic.fence
    ],
  });
  const okSpec32 = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "65500" } },
      { op: "eq", a: { op: "bitand", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "3" } }, b: { op: "lit", sort: "u32", v: "0" } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "32" } }],
  });

  const wasm32Path = join(dir, "ok32.wasm");
  const spec32Path = join(dir, "ok32.spec.json");
  const cacheDir = join(dir, "cache");
  writeFileSync(wasm32Path, Buffer.from(okMod32));
  writeFileSync(spec32Path, okSpec32, "utf8");

  const rMain = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", wasm32Path,
    "--func", "f",
    "--spec", spec32Path,
    "--solver", "z3",
    "--blocking-context", "main",
    "--cache-dir", cacheDir,
  ]);
  assert.equal(rMain.status, 0, rMain.stdout + rMain.stderr);
  const mainRep = JSON.parse(rMain.stdout) as Record<string, unknown>;
  assert.equal(mainRep.verdict, "PROVED");
  assert.equal(mainRep.lowering, "wasm32-threads-v1");
  assert.equal(mainRep.concurrency_model, "single-thread-atomics");
  assert.equal(mainRep.shared_memory, false);
  assert.equal(mainRep.atomics_count, 8);
  assert.equal(mainRep.proof_scope, "post-instantiation-invocation");
  assert.equal(mainRep.blocking_context, "main");
  assert.equal(mainRep.entry_abi_granted, false);
  assert.equal(mainRep.ptr_align, 1);
  assert.equal(mainRep.host_memory_model_unverified, true);
  assert.equal((mainRep.cache as { hit: boolean }).hit, false);
  assert.equal(validateProveReportV2(rMain.stdout).ok, true);

  // Warm-cache hit on identical context, MISS on different --blocking-context worker!
  const rMainHit = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", wasm32Path,
    "--func", "f",
    "--spec", spec32Path,
    "--solver", "z3",
    "--blocking-context", "main",
    "--cache-dir", cacheDir,
  ]);
  assert.equal(rMainHit.status, 0, rMainHit.stdout + rMainHit.stderr);
  assert.equal((JSON.parse(rMainHit.stdout) as { cache: { hit: boolean } }).cache.hit, true);

  const rWorkerMiss = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", wasm32Path,
    "--func", "f",
    "--spec", spec32Path,
    "--solver", "z3",
    "--blocking-context", "worker",
    "--cache-dir", cacheDir,
  ]);
  assert.equal(rWorkerMiss.status, 0, rWorkerMiss.stdout + rWorkerMiss.stderr);
  const workerRep = JSON.parse(rWorkerMiss.stdout) as Record<string, unknown>;
  assert.equal((workerRep.cache as { hit: boolean }).hit, false, "worker context must NOT hit main cache entry");
  assert.equal(workerRep.blocking_context, "worker");
  assert.notEqual((workerRep.cache as { key: string }).key, (mainRep.cache as { key: string }).key);

  // 2. Closed-key schema negative controls: missing threads field OR threads field on legacy lowering
  const missingField = { ...mainRep };
  delete missingField.host_memory_model_unverified;
  assert.equal(validateProveReportV2(JSON.stringify(missingField)).ok, false);

  const legacyWithThreadsField = { ...mainRep, lowering: "wasm32-v1", target: "wasm32" };
  assert.equal(validateProveReportV2(JSON.stringify(legacyWithThreadsField)).ok, false);

  // 3. Positive wasm64-threads proof (i64.atomic.rmw.add + i64.atomic.load)
  const okMod64 = makeWasmMod({
    memory64: true,
    params: [I64],
    results: [I64],
    body: [
      0x20, 0, 0x42, 40, 0xfe, 0x18, 0x03, 0x00, // i64.atomic.store [p] = 40
      0x20, 0, 0x42, 2, 0xfe, 0x1f, 0x03, 0x00, 0x1a, // i64.atomic.rmw.add [p], 2
      0x20, 0, 0xfe, 0x11, 0x03, 0x00, // i64.atomic.load [p] -> 42
    ],
  });
  const okSpec64 = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [
      { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "65500" } },
      { op: "eq", a: { op: "bitand", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "7" } }, b: { op: "lit", sort: "u64", v: "0" } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: "42" } }],
  });
  const wasm64Path = join(dir, "ok64.wasm");
  const spec64Path = join(dir, "ok64.spec.json");
  writeFileSync(wasm64Path, Buffer.from(okMod64));
  writeFileSync(spec64Path, okSpec64, "utf8");
  const r64 = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm64-threads",
    "--wasm", wasm64Path,
    "--func", "f",
    "--spec", spec64Path,
    "--solver", "z3",
    "--no-cache",
  ]);
  assert.equal(r64.status, 0, r64.stdout + r64.stderr);
  assert.equal((JSON.parse(r64.stdout) as { lowering: string }).lowering, "wasm64-threads-v1");
  assert.equal(validateProveReportV2(r64.stdout).ok, true);

  // 4. Negative: unaligned ptr (drop alignment requires) -> REFUTED with concrete CEX!
  const unalignedSpecPath = join(dir, "unaligned.spec.json");
  writeFileSync(
    unalignedSpecPath,
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "65500" } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "32" } }],
    }),
    "utf8",
  );
  const rUnalign = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", wasm32Path,
    "--func", "f",
    "--spec", unalignedSpecPath,
    "--solver", "z3",
    "--no-cache",
  ]);
  assert.equal(rUnalign.status, 1);
  const unalignRep = JSON.parse(rUnalign.stdout) as { verdict: string; counterexample: { unweakened: boolean } | null };
  assert.equal(unalignRep.verdict, "REFUTED");
  assert.equal(unalignRep.counterexample?.unweakened, true);

  // 5. Negative: buggy CAS (expected != stored, so postcondition expecting new value is REFUTED with CEX)
  const buggyCasPath = join(dir, "buggy-cas.wasm");
  writeFileSync(
    buggyCasPath,
    Buffer.from(
      makeWasmMod({
        params: [I32],
        results: [I32],
        body: [
          0x20, 0, 0x41, 1, 0xfe, 0x17, 0x02, 0x00, // store 1
          0x20, 0, 0x41, 2, 0x41, 32, 0xfe, 0x48, 0x02, 0x00, 0x1a, // CAS expects 2 (fails!)
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, // returns 1, not 32!
        ],
      }),
    ),
  );
  const rBuggyCas = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", buggyCasPath,
    "--func", "f",
    "--spec", spec32Path,
    "--solver", "z3",
    "--no-cache",
  ]);
  assert.equal(rBuggyCas.status, 1);
  assert.equal((JSON.parse(rBuggyCas.stdout) as { verdict: string }).verdict, "REFUTED");

  // 6. Reachable vs unreachable unshared wait32
  const waitBranchMod = makeWasmMod({
    params: [I32],
    results: [I32],
    body: [
      0x20, 0, 0x41, 0, 0x47, // if p != 0 -> wait32 (traps on unshared!)
      0x04, I32,
        0x41, 0, 0x41, 0, 0x42, 0, 0xfe, 0x01, 0x02, 0x00,
      0x05,
        0x41, 32,
      0x0b,
    ],
  });
  const waitPath = join(dir, "wait.wasm");
  writeFileSync(waitPath, Buffer.from(waitBranchMod));

  // When p can be non-zero -> wait is reachable -> REFUTED!
  const rWaitReach = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", waitPath,
    "--func", "f",
    "--spec", spec32Path,
    "--solver", "z3",
    "--no-cache",
  ]);
  assert.equal(rWaitReach.status, 1);
  assert.equal((JSON.parse(rWaitReach.stdout) as { verdict: string }).verdict, "REFUTED");

  // When requires pins p == 0 -> wait is unreachable -> PROVED!
  const waitUnreachSpec = join(dir, "wait-unreach.spec.json");
  writeFileSync(
    waitUnreachSpec,
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "0" } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "32" } }],
    }),
    "utf8",
  );
  const rWaitUnreach = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32-threads",
    "--wasm", waitPath,
    "--func", "f",
    "--spec", waitUnreachSpec,
    "--solver", "z3",
    "--no-cache",
  ]);
  assert.equal(rWaitUnreach.status, 0, rWaitUnreach.stdout + rWaitUnreach.stderr);
  assert.equal((JSON.parse(rWaitUnreach.stdout) as { verdict: string }).verdict, "PROVED");

  // 7. Shared memory strictly refused: prove-shared-memory-unsupported
  const sharedMod32 = makeWasmMod({ shared: true, params: [I32], results: [I32], body: [0x20, 0] });
  const sharedMod64 = makeWasmMod({ memory64: true, shared: true, params: [I64], results: [I64], body: [0x20, 0] });
  const sp32 = parseAndValidateSpec(okSpec32, null);
  const sp64 = parseAndValidateSpec(okSpec64, null);
  assert.equal(sp32.ok, true);
  assert.equal(sp64.ok, true);
  if (sp32.ok && sp64.ok) {
    const e32 = emitWasm32ThreadsProofVcs(sharedMod32, "f", sp32.spec, null);
    assert.equal(e32.ok, false);
    if (!e32.ok) assert.equal(e32.code, "prove-shared-memory-unsupported");

    const e64 = emitWasm64ThreadsProofVcs(sharedMod64, "f", sp64.spec, null);
    assert.equal(e64.ok, false);
    if (!e64.ok) assert.equal(e64.code, "prove-shared-memory-unsupported");
  }
});

test("CT verifier enforces shared refusal, secret address, secret operand, implicit old-memory taint, and passes public atomics", () => {
  const mkSecretSpec = (sort: "u32" | "u64") => {
    const res = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "pub", kind: "int", sort },
          { name: "sec", kind: "int", sort },
        ],
        returns: [{ name: "r", sort }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
        secrets: {
          params: [{ name: "sec", scope: "value" }],
          returns: [{ name: "r", classification: "secret" }],
          outputs: [],
          erase: { memory: [] },
        },
      }),
      null,
    );
    if (!res.ok) assert.fail(res.message);
    return res.spec;
  };
  const spec32 = mkSecretSpec("u32");
  const spec64 = mkSecretSpec("u64");

  // 1. Positive: public atomic RMW on public memory + secret XOR returned, erasing local 1 before return
  const pubAtomic32 = makeWasmMod({
    params: [I32, I32],
    results: [I32],
    body: [
      0x20, 0, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, // public atomic.rmw.add [pub], 1
      0x20, 1, 0x73, // xor with secret
      0x41, 0, 0x21, 1, // erase secret local 1 before return
    ],
  });
  const okCt32 = verifySideChannelWasm32Threads(pubAtomic32, "f", spec32, null, "wasm32-threads-ct-v1");
  if (!okCt32.ok) assert.fail(okCt32.message);

  const pubAtomic64 = makeWasmMod({
    memory64: true,
    params: [I64, I64],
    results: [I64],
    body: [
      0x20, 0, 0x42, 1, 0xfe, 0x1f, 0x03, 0x00, // public i64.atomic.rmw.add [pub], 1
      0x20, 1, 0x85, // i64.xor with secret
      0x42, 0, 0x21, 1, // erase secret local 1 before return
    ],
  });
  const okCt64 = verifySideChannelWasm64Threads(pubAtomic64, "f", spec64, null, "wasm64-threads-ct-v1");
  if (!okCt64.ok) assert.fail(okCt64.message);

  // 2. Secret address on atomic op -> ct-secret-mem-addr
  const secAddr = makeWasmMod({
    params: [I32, I32],
    results: [I32],
    body: [0x20, 1, 0xfe, 0x10, 0x02, 0x00],
  });
  const rSecAddr = verifySideChannelWasm32Threads(secAddr, "f", spec32, null, "wasm32-threads-ct-v1");
  assert.equal(rSecAddr.ok, false);
  if (!rSecAddr.ok) assert.equal(rSecAddr.code, "ct-secret-mem-addr");

  // 3. Secret explicit operand on atomic RMW -> ct-secret-var-latency
  const secOp = makeWasmMod({
    params: [I32, I32],
    results: [I32],
    body: [0x20, 0, 0x20, 1, 0xfe, 0x1e, 0x02, 0x00],
  });
  const rSecOp = verifySideChannelWasm32Threads(secOp, "f", spec32, null, "wasm32-threads-ct-v1");
  assert.equal(rSecOp.ok, false);
  if (!rSecOp.ok) assert.equal(rSecOp.code, "ct-secret-var-latency");

  // 4. Implicit secret old-memory value on CAS (plain secret store sets memTaint=1, then CAS with public operands!) -> ct-secret-var-latency
  const implicitMemCas = makeWasmMod({
    params: [I32, I32],
    results: [I32],
    body: [
      0x20, 0, 0x20, 1, 0x36, 0x02, 0x00, // plain store secret to memory -> memTaint = 1
      0x20, 0, 0x41, 0, 0x41, 1, 0xfe, 0x48, 0x02, 0x00, // CAS with public operands on tainted memory!
    ],
  });
  const rImplicit = verifySideChannelWasm32Threads(implicitMemCas, "f", spec32, null, "wasm32-threads-ct-v1");
  assert.equal(rImplicit.ok, false);
  if (!rImplicit.ok) assert.equal(rImplicit.code, "ct-secret-var-latency");

  // 5. Shared-memory module unconditionally refused -> ct-shared-memory-unsupported
  const sharedCt32 = makeWasmMod({ shared: true, params: [I32, I32], results: [I32], body: [0x20, 1] });
  const rShared32 = verifySideChannelWasm32Threads(sharedCt32, "f", spec32, null, "wasm32-threads-ct-v1");
  assert.equal(rShared32.ok, false);
  if (!rShared32.ok) assert.equal(rShared32.code, "ct-shared-memory-unsupported");

  const sharedCt64 = makeWasmMod({ memory64: true, shared: true, params: [I64, I64], results: [I64], body: [0x20, 1] });
  const rShared64 = verifySideChannelWasm64Threads(sharedCt64, "f", spec64, null, "wasm64-threads-ct-v1");
  assert.equal(rShared64.ok, false);
  if (!rShared64.ok) assert.equal(rShared64.code, "ct-shared-memory-unsupported");

  // 6. Security DoS regression: oversized function (> 128 KiB body cap, well under 1 MiB module)
  // must be refused cheaply before allocating taint states (`ct-analysis-budget`).
  const bigBody: number[] = new Array<number>(132_000).fill(0x01); // 132_000 x nop (> 128 KiB)
  bigBody.push(0x20, 1, 0x41, 0, 0x21, 1); // return sec; erase local 1
  const bigMod32 = makeWasmMod({ params: [I32, I32], results: [I32], locals: [[64, I32]], body: bigBody });
  const t0 = Date.now();
  const rBig = verifySideChannelWasm32Threads(bigMod32, "f", spec32, null, "wasm32-threads-ct-v1");
  const elapsedMs = Date.now() - t0;
  assert.equal(rBig.ok, false);
  if (!rBig.ok) assert.equal(rBig.code, "ct-analysis-budget");
  assert.ok(elapsedMs < 2000, `oversized function refusal took ${String(elapsedMs)}ms (expected cheap refusal)`);

  // Same oversized module via CLI --mode side-channel refuses cheaply with ct-analysis-budget
  const dir = mkdtempSync(join(tmpdir(), "zerolang-prove-threads-dos-"));
  try {
    const bigWasmPath = join(dir, "big.wasm");
    const bigSpecPath = join(dir, "big.spec.json");
    writeFileSync(bigWasmPath, Buffer.from(bigMod32));
    writeFileSync(
      bigSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "pub", kind: "int", sort: "u32" },
          { name: "sec", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
        secrets: {
          params: [{ name: "sec", scope: "value" }],
          returns: [{ name: "r", classification: "secret" }],
          outputs: [],
          erase: { memory: [] },
        },
      }),
      "utf8",
    );
    const cliBig = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", bigWasmPath,
      "--func", "f",
      "--spec", bigSpecPath,
      "--mode", "side-channel",
      "--solver", "none",
    ]);
    assert.equal(cliBig.status, 1);
    const cliRep = JSON.parse(cliBig.stdout) as { ok: boolean; code: string; violation?: { code: string } };
    assert.equal(cliRep.ok, false);
    assert.equal(cliRep.violation?.code ?? cliRep.code, "ct-analysis-budget");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
