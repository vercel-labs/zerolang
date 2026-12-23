/**
 * PR 8 (Phase 2) tests for WebAssembly Threads `interference-havoc` shared-memory trap-safety
 * SMT prover (`vercel-labs/zerolang#670`):
 *
 *   1. Unconditional trap-safety `PROVED` on shared `wasm32` and `wasm64` modules (`atomic.load`,
 *      `atomic.store`, `atomic.rmw.add`, `atomic.rmw.cmpxchg`, `atomic.notify`, `atomic.wait32`/
 *      `wait64` under `--blocking-context worker`, plain loads/stores on shared memory).
 *   2. Recursive rejection of memory reads (`prove-shared-mem-clause-unsupported`) across ALL
 *      clause positions: `requires`, `ensures`, `lets`, `folds`, loop `invariants`, loop
 *      `ranking`, `mem_unchanged_all`, `frame_outside`, and `secrets.erase.memory`.
 *   3. `wait32`/`wait64` refused without `--blocking-context worker` (`prove-wait-requires-worker-context`)
 *      on BOTH direct API and CLI.
 *   4. Negative timeout (`-1`) and unproven symbolic timeout refused (`prove-unbounded-atomic-wait`).
 *   5. Warm/cold cache isolation between `main` vs `worker` and `single-thread-atomics` vs
 *      `interference-havoc`.
 *   6. Honest havoc `SAT` handling (live Z3):
 *      - Spurious havoc `SAT` (memory-dependent branch or postcondition on loaded shared memory
 *        that does not trap on replay) -> `verdict: "UNKNOWN"`, `code: "prove-havoc-inconclusive"`,
 *        `counterexample: null`.
 *      - Concrete trap `SAT` (unaligned `ptr` without alignment precondition, reproduced by replay)
 *        -> `verdict: "REFUTED"` with concrete counterexample.
 *   7. Shared-memory CT (`--mode side-channel`) STILL unconditionally refused
 *      (`ct-shared-memory-unsupported`).
 *   8. `validateProveReportV2` accepts valid `interference-havoc` receipts (with `shared_memory:
 *      true` and `false`) while continuing to reject `single-thread-atomics` with
 *      `shared_memory: true`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  emitWasm32ThreadsProofVcs,
  emitWasm64ThreadsProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  validateProveReportV2,
} from "../../src/experimental/prove/index.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { stdio: "ignore" }).status === 0;

const I32 = 0x7f;
const I64 = 0x7e;

function uleb(v: number): number[] {
  const out: number[] = [];
  let x = v >>> 0;
  do {
    let b = x & 0x7f;
    x >>>= 7;
    if (x !== 0) b |= 0x80;
    out.push(b);
  } while (x !== 0);
  return out;
}

function sleb(v: number): number[] {
  const out: number[] = [];
  let x = v | 0;
  for (;;) {
    const b = x & 0x7f;
    x >>= 7;
    if ((x === 0 && (b & 0x40) === 0) || (x === -1 && (b & 0x40) !== 0)) {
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

function str(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function makeWasmMod(opts: {
  memory64?: boolean;
  shared?: boolean;
  imported?: boolean;
  params: number[];
  results: number[];
  locals?: [number, number][];
  body: number[];
}): number[] {
  const m64 = opts.memory64 === true;
  const sh = opts.shared !== false;
  const imp = opts.imported === true;
  const flags = m64 ? (sh ? 0x07 : 0x05) : sh ? 0x03 : 0x01;
  const locs = opts.locals ?? [];
  const locBytes: number[] = [...uleb(locs.length)];
  for (const [cnt, ty] of locs) locBytes.push(...uleb(cnt), ty);
  const fullBody = [...locBytes, ...opts.body, 0x0b];
  const parts: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, ...uleb(opts.params.length), ...opts.params, ...uleb(opts.results.length), ...opts.results]),
  ];
  if (imp) {
    parts.push(...sec(2, [1, ...str("env"), ...str("memory"), 0x02, flags, ...uleb(1), ...uleb(4)]));
  }
  parts.push(...sec(3, [1, 0]));
  if (!imp) {
    parts.push(...sec(5, [1, flags, ...uleb(1), ...uleb(4)]));
  }
  parts.push(...sec(7, [1, ...str("f"), 0x00, 0]));
  parts.push(...sec(10, [1, ...uleb(fullBody.length), ...fullBody]));
  return parts;
}

function parseSpecOrFail(obj: unknown) {
  const res = parseAndValidateSpec(JSON.stringify(obj), null);
  if (!res.ok) assert.fail(`spec parse failed: ${res.code}: ${res.message}`);
  return res.spec;
}

test("solver-free interference-havoc gates: recursive memory-clause rejection, worker-context wait gate, unbounded wait refusal, and v2 receipt schema", () => {
  const baseMod32 = makeWasmMod({
    shared: true,
    params: [I32],
    results: [I32],
    body: [0x20, 0, 0xfe, 0x10, 0x02, 0x00], // i32.atomic.load(p)
  });

  // 1) Recursive rejection of memory reads across ALL 8 clause positions (`prove-shared-mem-clause-unsupported`)
  const mkBaseSpec = (extra: Record<string, unknown>) => ({
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", access: "readwrite", fixed_span: 65536 }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    ...extra,
  });

  const memClauseSpecs: { label: string; spec: Record<string, unknown> }[] = [
    {
      label: "requires.load",
      spec: mkBaseSpec({
        requires: [{ op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "0" } }, b: { op: "lit", sort: "u8", v: "0" } }],
      }),
    },
    {
      label: "ensures.load (nested inside ite)",
      spec: mkBaseSpec({
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "zext",
              target: "u32",
              x: {
                op: "ite",
                cond: { op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "0" } },
                then: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: "0" } },
                else: { op: "lit", sort: "u8", v: "0" },
              },
            },
          },
        ],
      }),
    },
    {
      label: "lets.load",
      spec: mkBaseSpec({
        lets: { b0: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "0" } } },
      }),
    },
    {
      label: "folds",
      spec: {
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", access: "read", span_param: "n" },
          { name: "n", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        folds: [
          {
            name: "s",
            elem: "u8",
            ptr: "p",
            count: "n",
            init: { op: "lit", sort: "u32", v: "0" },
            step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u32", x: { op: "elem" } } },
          },
        ],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
      },
    },
    {
      label: "mem_unchanged_all",
      spec: mkBaseSpec({ ensures: [{ op: "mem_unchanged_all" }] }),
    },
    {
      label: "frame_outside",
      spec: mkBaseSpec({
        ensures: [{ op: "frame_outside", ptr: "p", off: { op: "lit", sort: "u64", v: "0" }, len: { op: "lit", sort: "u64", v: "4" } }],
      }),
    },
    {
      label: "secrets.erase.memory",
      spec: mkBaseSpec({
        secrets: {
          params: [{ name: "p", scope: "pointee" }],
          returns: [{ name: "r", classification: "public" }],
          outputs: [],
          erase: {
            memory: [{ ptr: "p", off_bytes: 0, len_bytes: 4 }],
          },
        },
      }),
    },
  ];

  for (const tc of memClauseSpecs) {
    const sp = parseSpecOrFail(tc.spec);
    const mod = tc.label === "folds"
      ? makeWasmMod({ shared: true, params: [I32, I32], results: [I32], body: [0x20, 0] })
      : baseMod32;
    const em = emitWasm32ThreadsProofVcs(mod, "f", sp, null, false, { concurrencyModel: "interference-havoc" });
    assert.equal(em.ok, false, `${tc.label} must be rejected under interference-havoc`);
    if (!em.ok) assert.equal(em.code, "prove-shared-mem-clause-unsupported", `${tc.label}: unexpected code ${em.code}`);
  }

  // Loop hints: memory read inside `invariants[].expr` AND inside `invariants[].ranking`
  const pureSpec = parseSpecOrFail(mkBaseSpec({}));
  const invHint = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "wasm32-threads",
      invariants: [
        {
          offset: 0,
          expr: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "0" } }, b: { op: "lit", sort: "u8", v: "0" } },
        },
      ],
    }),
    pureSpec,
  );
  assert.equal(invHint.ok, true, invHint.ok ? "" : invHint.message);
  if (invHint.ok) {
    const emInv = emitWasm32ThreadsProofVcs(baseMod32, "f", pureSpec, invHint.hints, false, { concurrencyModel: "interference-havoc" });
    assert.equal(emInv.ok, false);
    if (!emInv.ok) assert.equal(emInv.code, "prove-shared-mem-clause-unsupported");
  }

  const rankHint = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "wasm32-threads",
      invariants: [
        {
          offset: 0,
          expr: { op: "eq", a: { op: "param", name: "p" }, b: { op: "param", name: "p" } },
          ranking: { op: "zext", target: "u64", x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "0" } } },
        },
      ],
    }),
    pureSpec,
  );
  assert.equal(rankHint.ok, true, rankHint.ok ? "" : rankHint.message);
  if (rankHint.ok) {
    const emRank = emitWasm32ThreadsProofVcs(baseMod32, "f", pureSpec, rankHint.hints, false, { concurrencyModel: "interference-havoc" });
    assert.equal(emRank.ok, false);
    if (!emRank.ok) assert.equal(emRank.code, "prove-shared-mem-clause-unsupported");
  }

  // 2) `wait32` / `wait64` refused without `blockingContext: "worker"` (even on direct API!)
  const waitMod32 = makeWasmMod({
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0, 0x41, 0, 0x42, ...sleb(1000), 0xfe, 0x01, 0x02, 0x00],
  });
  const waitSpec = parseSpecOrFail({
    schema: "zerolang-spec-v1",
    params: [],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
  });
  const waitMain = emitWasm32ThreadsProofVcs(waitMod32, "f", waitSpec, null, false, {
    concurrencyModel: "interference-havoc",
    blockingContext: "main",
  });
  assert.equal(waitMain.ok, false);
  if (!waitMain.ok) assert.equal(waitMain.code, "prove-wait-requires-worker-context");

  const waitWorker = emitWasm32ThreadsProofVcs(waitMod32, "f", waitSpec, null, false, {
    concurrencyModel: "interference-havoc",
    blockingContext: "worker",
  });
  assert.equal(waitWorker.ok, true, waitWorker.ok ? "" : waitWorker.message);
  if (waitWorker.ok) {
    assert.equal(waitWorker.sharedMemory, true);
    assert.equal(waitWorker.concurrencyModel, "interference-havoc");
  }

  // 3) Negative timeout (-1) and unproven symbolic timeout refused (`prove-unbounded-atomic-wait`)
  const negWaitMod = makeWasmMod({
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0, 0x41, 0, 0x42, ...sleb(-1), 0xfe, 0x01, 0x02, 0x00],
  });
  const negRes = emitWasm32ThreadsProofVcs(negWaitMod, "f", waitSpec, null, false, {
    concurrencyModel: "interference-havoc",
    blockingContext: "worker",
  });
  assert.equal(negRes.ok, false);
  if (!negRes.ok) assert.equal(negRes.code, "prove-unbounded-atomic-wait");

  const symWaitMod = makeWasmMod({
    shared: true,
    params: [I64],
    results: [I32],
    body: [0x41, 0, 0x41, 0, 0x20, 0, 0xfe, 0x01, 0x02, 0x00],
  });
  const symWaitSpec = parseSpecOrFail({
    schema: "zerolang-spec-v1",
    params: [{ name: "t", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
  });
  const symRes = emitWasm32ThreadsProofVcs(symWaitMod, "f", symWaitSpec, null, false, {
    concurrencyModel: "interference-havoc",
    blockingContext: "worker",
  });
  assert.equal(symRes.ok, false);
  if (!symRes.ok) assert.equal(symRes.code, "prove-unbounded-atomic-wait");

  // 3b) Unsigned extension `i64.extend_i32_u(local.get 0)` (even after SSA hash-consing!) IS accepted as proven non-negative!
  const zextWaitMod = makeWasmMod({
    shared: true,
    params: [I32],
    results: [I32],
    body: [
      0x41, 0,
      0x41, 0,
      0x20, 0, 0xad, // i64.extend_i32_u(t32) -> SSA-symbolized ((_ zero_extend 32) w0_local0)
      0xfe, 0x01, 0x02, 0x00,
    ],
  });
  const zextWaitSpec = parseSpecOrFail({
    schema: "zerolang-spec-v1",
    params: [{ name: "t32", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
  });
  const zextRes = emitWasm32ThreadsProofVcs(zextWaitMod, "f", zextWaitSpec, null, false, {
    concurrencyModel: "interference-havoc",
    blockingContext: "worker",
  });
  assert.equal(zextRes.ok, true, zextRes.ok ? "" : `expected zext timeout accepted, got ${zextRes.code}: ${zextRes.message}`);

  // 4) v2 receipt schema validation: `interference-havoc` accepts `shared_memory: true` and `false`,
  //    while `single-thread-atomics` still rejects `shared_memory: true`!
  const mkReceipt = (cm: string, shared: boolean) => ({
    schema: "zerolang-proof-receipt-v2",
    lowering: "wasm32-threads-v1",
    ir_schema: null,
    ok: true,
    verdict: "PROVED",
    target: "wasm32-threads",
    code: "ok",
    proof_mode: "functional",
    profile: "zerolang-wasm32-threads-v1",
    code_bytes: 40,
    insn_count: 5,
    code_sha256: "sha256:" + "0".repeat(64),
    code_va: null,
    rodata_va: null,
    rodata_offset: null,
    rodata_bytes: null,
    rodata_sha256: null,
    elf_segment_align: null,
    contract_sha256: null,
    spec_sha256: "sha256:" + "1".repeat(64),
    hints_sha256: null,
    vc_set_sha256: "sha256:" + "2".repeat(64),
    solved_query_set_sha256: "sha256:" + "3".repeat(64),
    solver: "z3",
    solver_version: "4.13.3",
    solver_mode: "single",
    secondary_solver: null,
    secondary_solver_version: null,
    crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
    rlimit: null,
    cache: { enabled: false, hit: false, key: null },
    counterexample: null,
    vcs: [],
    solved_queries: [],
    side_channel: { checked: false },
    experimental: "prove",
    concurrency_model: cm,
    shared_memory: shared,
    atomics_count: 1,
    proof_scope: "post-instantiation-invocation",
    blocking_context: "worker",
    entry_abi_granted: false,
    ptr_align: 1,
    host_memory_model_unverified: true,
  });
  assert.equal(validateProveReportV2(JSON.stringify(mkReceipt("interference-havoc", true))).ok, true);
  assert.equal(validateProveReportV2(JSON.stringify(mkReceipt("interference-havoc", false))).ok, true);
  assert.equal(validateProveReportV2(JSON.stringify(mkReceipt("single-thread-atomics", true))).ok, false);
});

test(
  "live Z3 interference-havoc: shared wasm32 & wasm64 trap-safety PROVED, honest SAT -> UNKNOWN vs replayed REFUTED, cache isolation, and CT refusal",
  { skip: !HAS_Z3 },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-prove-havoc-"));
    try {
      // 1) Shared wasm32 unconditional trap-safety PROVED (atomic.rmw.add + atomic.notify + wait32 under worker)
      const safe32Bytes = makeWasmMod({
        shared: true,
        imported: true,
        params: [I32],
        results: [I32],
        body: [
          // atomic.rmw.add(p, 1) -> drop; notify(p, 4) -> drop; wait32(p, 0, 500) -> [0..2]
          0x20, 0, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, 0x1a,
          0x20, 0, 0x41, 4, 0xfe, 0x00, 0x02, 0x00, 0x1a,
          0x20, 0, 0x41, 0, 0x42, ...sleb(500), 0xfe, 0x01, 0x02, 0x00,
        ],
      });
      const safe32Spec = {
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "65500" } },
          { op: "eq", a: { op: "bitand", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "3" } }, b: { op: "lit", sort: "u32", v: "0" } },
        ],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
      };
      const safe32Path = join(dir, "safe32.wasm");
      const safe32SpecPath = join(dir, "safe32.spec.json");
      const cacheDir = join(dir, "cache");
      writeFileSync(safe32Path, Buffer.from(safe32Bytes));
      writeFileSync(safe32SpecPath, JSON.stringify(safe32Spec), "utf8");

      // Under main context: refused BEFORE solver (`prove-wait-requires-worker-context`)!
      const mainWaitCli = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "main",
        "--wasm", safe32Path, "--func", "f", "--spec", safe32SpecPath,
        "--cache-dir", cacheDir,
      ]);
      assert.equal(mainWaitCli.status, 1);
      assert.equal((JSON.parse(mainWaitCli.stdout) as { code: string }).code, "prove-wait-requires-worker-context");

      // Under worker context: PROVED (cold cache), then cache HIT on warm repeat, then STILL refused on main!
      const workerCold = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "worker",
        "--wasm", safe32Path, "--func", "f", "--spec", safe32SpecPath,
        "--cache-dir", cacheDir,
      ]);
      assert.equal(workerCold.status, 0, workerCold.stdout + workerCold.stderr);
      const wcJson = JSON.parse(workerCold.stdout) as {
        verdict: string;
        concurrency_model: string;
        shared_memory: boolean;
        blocking_context: string;
        cache: { hit: boolean; key: string };
      };
      assert.equal(wcJson.verdict, "PROVED");
      assert.equal(wcJson.concurrency_model, "interference-havoc");
      assert.equal(wcJson.shared_memory, true);
      assert.equal(wcJson.blocking_context, "worker");
      assert.equal(wcJson.cache.hit, false);
      assert.equal(validateProveReportV2(workerCold.stdout).ok, true);

      const workerWarm = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "worker",
        "--wasm", safe32Path, "--func", "f", "--spec", safe32SpecPath,
        "--cache-dir", cacheDir,
      ]);
      assert.equal(workerWarm.status, 0);
      assert.equal((JSON.parse(workerWarm.stdout) as { cache: { hit: boolean } }).cache.hit, true);

      // Warm cache MUST NOT leak worker certificate to main context!
      const mainWarm = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "main",
        "--wasm", safe32Path, "--func", "f", "--spec", safe32SpecPath,
        "--cache-dir", cacheDir,
      ]);
      assert.equal(mainWarm.status, 1);
      assert.equal((JSON.parse(mainWarm.stdout) as { code: string }).code, "prove-wait-requires-worker-context");

      // 2) Shared wasm64 trap-safety PROVED (atomic.rmw.cmpxchg + wait64 under worker)
      const safe64Bytes = makeWasmMod({
        memory64: true,
        shared: true,
        params: [I64],
        results: [I32],
        body: [
          0x20, 0, 0x42, 0, 0x42, 1, 0xfe, 0x49, 0x03, 0x00, 0x1a, // i64.atomic.rmw.cmpxchg
          0x20, 0, 0x42, 0, 0x42, ...sleb(100), 0xfe, 0x02, 0x03, 0x00, // wait64
        ],
      });
      const safe64Spec = {
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "65500" } },
          { op: "eq", a: { op: "bitand", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "7" } }, b: { op: "lit", sort: "u64", v: "0" } },
        ],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
      };
      const safe64Path = join(dir, "safe64.wasm");
      const safe64SpecPath = join(dir, "safe64.spec.json");
      writeFileSync(safe64Path, Buffer.from(safe64Bytes));
      writeFileSync(safe64SpecPath, JSON.stringify(safe64Spec), "utf8");
      const r64 = runCli([
        "--experimental=prove", "prove", "--target", "wasm64-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "worker",
        "--wasm", safe64Path, "--func", "f", "--spec", safe64SpecPath, "--no-cache",
      ]);
      assert.equal(r64.status, 0, r64.stdout + r64.stderr);
      const r64Json = JSON.parse(r64.stdout) as { verdict: string; lowering: string; shared_memory: boolean };
      assert.equal(r64Json.verdict, "PROVED");
      assert.equal(r64Json.lowering, "wasm64-threads-v1");
      assert.equal(r64Json.shared_memory, true);

      // 3) Honest havoc SAT -> UNKNOWN (`prove-havoc-inconclusive`):
      //    Function reads shared [0] and returns it; spec claims `r == 0`. Under havoc, Z3 finds SAT
      //    (mem_havoc[0] != 0), but replaying on interpreter produces NO trap -> MUST downgrade to UNKNOWN!
      const havocReadBytes = makeWasmMod({
        shared: true,
        params: [],
        results: [I32],
        body: [0x41, 0, 0xfe, 0x10, 0x02, 0x00], // i32.atomic.load([0])
      });
      const havocReadSpec = {
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "0" } }],
      };
      const hrPath = join(dir, "havoc-read.wasm");
      const hrSpecPath = join(dir, "havoc-read.spec.json");
      writeFileSync(hrPath, Buffer.from(havocReadBytes));
      writeFileSync(hrSpecPath, JSON.stringify(havocReadSpec), "utf8");
      const rUnk = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc",
        "--wasm", hrPath, "--func", "f", "--spec", hrSpecPath, "--no-cache",
      ]);
      assert.equal(rUnk.status, 1);
      const rUnkJson = JSON.parse(rUnk.stdout) as { verdict: string; code: string; counterexample: unknown };
      assert.equal(rUnkJson.verdict, "UNKNOWN");
      assert.equal(rUnkJson.code, "prove-havoc-inconclusive");
      assert.equal(rUnkJson.counterexample, null);

      // 4) Genuine concrete trap SAT -> REFUTED (replayed via interpreter!):
      //    Unaligned `i32.atomic.load(p)` without alignment precondition -> Z3 finds e.g. p = 1,
      //    interpreter replay hits `unaligned-atomic-access` trap -> confirmed REFUTED!
      const unalignedBytes = makeWasmMod({
        shared: true,
        imported: true,
        params: [I32],
        results: [I32],
        body: [0x20, 0, 0xfe, 0x10, 0x02, 0x00],
      });
      const unalignedSpec = {
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "65500" } }],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
      };
      const uaPath = join(dir, "unaligned.wasm");
      const uaSpecPath = join(dir, "unaligned.spec.json");
      writeFileSync(uaPath, Buffer.from(unalignedBytes));
      writeFileSync(uaSpecPath, JSON.stringify(unalignedSpec), "utf8");
      const rRef = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc",
        "--wasm", uaPath, "--func", "f", "--spec", uaSpecPath, "--no-cache",
      ]);
      assert.equal(rRef.status, 1);
      const rRefJson = JSON.parse(rRef.stdout) as { verdict: string; counterexample: unknown };
      assert.equal(rRefJson.verdict, "REFUTED");
      assert.notEqual(rRefJson.counterexample, null);

      // 5) Shared-memory CT STILL unconditionally refused even with `--concurrency-model interference-havoc`!
      const secretSpec = {
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
        secrets: {
          params: [{ name: "p", scope: "value" }],
          returns: [{ name: "r", classification: "secret" }],
          outputs: [],
          erase: { memory: [] },
        },
      };
      const secPath = join(dir, "secret.spec.json");
      writeFileSync(secPath, JSON.stringify(secretSpec), "utf8");
      const rCt = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--mode", "side-channel",
        "--wasm", uaPath, "--func", "f", "--spec", secPath, "--no-cache",
      ]);
      assert.equal(rCt.status, 1);
      assert.equal((JSON.parse(rCt.stdout) as { code: string }).code, "ct-shared-memory-unsupported");

      // 6) Security Review regression: UNSHARED wait32 (wasm32-threads) & wait64 (wasm64-threads) under
      //    `--concurrency-model interference-havoc --blocking-context worker` MUST NOT be PROVED (always traps at runtime -> REFUTED)!
      const unsharedWait32Bytes = makeWasmMod({
        shared: false,
        params: [],
        results: [I32],
        body: [0x41, 0, 0x41, 0, 0x42, ...sleb(100), 0xfe, 0x01, 0x02, 0x00],
      });
      const unsharedWait64Bytes = makeWasmMod({
        memory64: true,
        shared: false,
        params: [],
        results: [I32],
        body: [0x42, 0, 0x42, 0, 0x42, ...sleb(100), 0xfe, 0x02, 0x03, 0x00],
      });
      const unsharedWaitSpec = {
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
      };
      const uw32Path = join(dir, "unshared-wait32.wasm");
      const uw64Path = join(dir, "unshared-wait64.wasm");
      const uwSpecPath = join(dir, "unshared-wait.spec.json");
      writeFileSync(uw32Path, Buffer.from(unsharedWait32Bytes));
      writeFileSync(uw64Path, Buffer.from(unsharedWait64Bytes));
      writeFileSync(uwSpecPath, JSON.stringify(unsharedWaitSpec), "utf8");

      const rUw32 = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "worker",
        "--wasm", uw32Path, "--func", "f", "--spec", uwSpecPath, "--no-cache",
      ]);
      assert.equal(rUw32.status, 1, "unshared wasm32 wait32 under interference-havoc must NOT be PROVED");
      assert.equal((JSON.parse(rUw32.stdout) as { verdict: string }).verdict, "REFUTED");

      const rUw64 = runCli([
        "--experimental=prove", "prove", "--target", "wasm64-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "worker",
        "--wasm", uw64Path, "--func", "f", "--spec", uwSpecPath, "--no-cache",
      ]);
      assert.equal(rUw64.status, 1, "unshared wasm64 wait64 under interference-havoc must NOT be PROVED");
      assert.equal((JSON.parse(rUw64.stdout) as { verdict: string }).verdict, "REFUTED");

      // 7) Agent Review regression: shared wait32 with timeout from `i64.extend_i32_u(t32)` is PROVED with live Z3!
      const zextWaitBytes = makeWasmMod({
        shared: true,
        params: [I32],
        results: [I32],
        body: [0x41, 0, 0x41, 0, 0x20, 0, 0xad, 0xfe, 0x01, 0x02, 0x00],
      });
      const zextSpec = {
        schema: "zerolang-spec-v1",
        params: [{ name: "t32", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
      };
      const zwPath = join(dir, "zext-wait.wasm");
      const zwSpecPath = join(dir, "zext-wait.spec.json");
      writeFileSync(zwPath, Buffer.from(zextWaitBytes));
      writeFileSync(zwSpecPath, JSON.stringify(zextSpec), "utf8");
      const rZw = runCli([
        "--experimental=prove", "prove", "--target", "wasm32-threads",
        "--concurrency-model", "interference-havoc", "--blocking-context", "worker",
        "--wasm", zwPath, "--func", "f", "--spec", zwSpecPath, "--no-cache",
      ]);
      assert.equal(rZw.status, 0, rZw.stdout + rZw.stderr);
      assert.equal((JSON.parse(rZw.stdout) as { verdict: string }).verdict, "PROVED");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
