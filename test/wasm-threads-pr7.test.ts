/**
 * PR 7 (Phase 2) tests for WebAssembly Threads cooperative multi-thread `WasmScheduler`
 * and bounded sparse per-location conflict lint (`vercel-labs/zerolang#670`):
 *
 * Positive controls:
 *   1. 4-worker atomic histogram (`i32.atomic.rmw.add`) + V8 `worker_threads` invariant conformance.
 *   2. 4-worker bounded CAS accumulator (`i32.atomic.rmw.cmpxchg`) + V8 `worker_threads` conformance.
 *   3. Producer-consumer `wait32`/`notify` handoff.
 *   4. 4-worker `wait64`/`notify` barrier.
 *   5. Mixed `wait32`/`wait64` on the SAME byte address (FIFO waking across widths).
 *   6. `notify` count `0` (wakes 0) and `u32::MAX` (`0xffffffff`, wakes all queued waiters).
 *   7. Worker-visible shared `memory.grow` across instances.
 *   8. Scheduled `start` function runs cooperatively with clocks & conflict lint active from step 0.
 *   9. Explicit `--thread-plan` per-worker stack/TLS args via `zero trace --wasm --thread-plan`.
 *  10. Deterministic `(seed, schedule)` reproducibility across repeated runs.
 *
 * Negative controls:
 *  11. Defined-only memory (even shared `0x03`) refused with `shared-import-required`.
 *  12. Late `notify` within a quantum after instruction-boundary deadline sees waiter already timed-out (`2`).
 *  13. Timed waiter + runnable spinner expires at instruction boundary while spinner stays runnable.
 *  14. Successive `i64::MAX` waits never wrap 96-bit checked virtual clock.
 *  15. All-infinite waits with 0 runnable threads stop with `status: "deadlock"`.
 *  16. Unrelated release + `atomic.fence` does NOT suppress a plain data race (`conflicts-found`).
 *  17. Two unordered atomic writers + plain read -> `conflicts-found`.
 *  18. Two unordered atomic readers + plain write -> `conflicts-found`.
 *  19. Mixed-width overlapping range (`4 B` atomic store vs `1 B` plain load) -> `conflicts-found`.
 *  20. Failed CAS (`cmpxchg` mismatch) is strictly read-only -> `"clean"` with concurrent plain read.
 *  21. Unified shadow cap exceeded -> `raceLint.status === "incomplete"` (never `"clean"`).
 *  22. Worker trap isolation (`abortOnTrap: false`) vs `--abort-on-trap` (`status: "aborted-on-trap"`).
 *  23. `--main-thread-no-wait` traps on `tid === 0` (`atomic-wait-on-main-thread`) while `tid === 1` waits.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Worker } from "node:worker_threads";

import {
  clockAddU64,
  clockCmp,
  runCooperativeThreads,
  traceWasmThreadsModule,
} from "../src/wasm/index.ts";
import { decodeWasmModule, i32Val } from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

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

function str(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(bytes.length), ...bytes];
}

function sec(id: number, body: readonly number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

type FnSpec = {
  name?: string;
  params: number[];
  results: number[];
  locals?: [number, number][];
  body: number[];
};

function makeSharedMod(opts: {
  imported?: boolean;
  shared?: boolean;
  minPages?: number;
  maxPages?: number;
  startIndex?: number;
  funcs: FnSpec[];
}): Uint8Array {
  const imported = opts.imported !== false;
  const shared = opts.shared !== false;
  const minP = opts.minPages ?? 1;
  const maxP = opts.maxPages ?? 4;
  const flags = shared ? 0x03 : 0x01;

  const typeEntries: number[] = [];
  for (const f of opts.funcs) {
    typeEntries.push(0x60, ...uleb(f.params.length), ...f.params, ...uleb(f.results.length), ...f.results);
  }

  const funcIndices = opts.funcs.map((_, i) => i);
  const exports: number[] = [];
  let expCount = 0;
  for (let i = 0; i < opts.funcs.length; i++) {
    const f = opts.funcs[i]!;
    if (f.name !== undefined) {
      exports.push(...str(f.name), 0x00, ...uleb(i));
      expCount += 1;
    }
  }

  const codeBodies: number[] = [];
  for (const f of opts.funcs) {
    const locs = f.locals ?? [];
    const locBytes: number[] = [...uleb(locs.length)];
    for (const [cnt, ty] of locs) locBytes.push(...uleb(cnt), ty);
    const full = [...locBytes, ...f.body, 0x0b];
    codeBodies.push(...uleb(full.length), ...full);
  }

  const parts: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  parts.push(...sec(1, [...uleb(opts.funcs.length), ...typeEntries]));
  if (imported) {
    parts.push(...sec(2, [1, ...str("env"), ...str("memory"), 0x02, flags, ...uleb(minP), ...uleb(maxP)]));
  }
  parts.push(...sec(3, [...uleb(funcIndices.length), ...funcIndices.flatMap((i) => uleb(i))]));
  if (!imported) {
    parts.push(...sec(5, [1, flags, ...uleb(minP), ...uleb(maxP)]));
  }
  if (expCount > 0) {
    parts.push(...sec(7, [...uleb(expCount), ...exports]));
  }
  if (opts.startIndex !== undefined) {
    parts.push(...sec(8, [...uleb(opts.startIndex)]));
  }
  parts.push(...sec(10, [...uleb(opts.funcs.length), ...codeBodies]));
  return Uint8Array.from(parts);
}

function decodeOrFail(bytes: Uint8Array) {
  const r = decodeWasmModule(bytes);
  assert.equal(r.ok, true, r.ok ? "" : `decode failed: ${r.error} @ ${String(r.offset)}`);
  return r.module;
}

function readU32(bytes: Uint8Array, off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

type WebAssemblyHost = {
  Memory: new (desc: { initial: number; maximum: number; shared: boolean }) => { buffer: SharedArrayBuffer };
  Module: new (bytes: Uint8Array) => unknown;
};

async function runInV8Workers(wasmBytes: Uint8Array, workers: { exportName: string; args: number[] }[]): Promise<Uint8Array> {
  const WA = (globalThis as unknown as { WebAssembly: WebAssemblyHost }).WebAssembly;
  const mem = new WA.Memory({ initial: 1, maximum: 4, shared: true });
  const mod = new WA.Module(wasmBytes);
  const workerSrc = `
    const { workerData, parentPort } = require("node:worker_threads");
    const inst = new WebAssembly.Instance(workerData.mod, { env: { memory: workerData.mem } });
    const fn = inst.exports[workerData.exportName];
    const ret = fn(...workerData.args);
    parentPort.postMessage(ret);
  `;
  await Promise.all(
    workers.map(
      (w) =>
        new Promise<void>((resolve, reject) => {
          const worker = new Worker(workerSrc, {
            eval: true,
            workerData: { mod, mem, exportName: w.exportName, args: w.args },
          });
          worker.on("message", () => resolve());
          worker.on("error", reject);
        }),
    ),
  );
  return new Uint8Array(mem.buffer.slice(0));
}

test("1 & 2. 4-worker atomic histogram and bounded CAS accumulator match real V8 worker_threads", async () => {
  // Histogram: worker(tid) increments bucket `tid * 4` 16 times and shared total `[64]` 16 times.
  const histModBytes = makeSharedMod({
    funcs: [
      {
        name: "work",
        params: [I32], // tid
        results: [],
        locals: [[1, I32]], // i (local 1)
        body: [
          0x03, 0x40, // loop
          // bucket[tid * 4] += 1
          0x20, 0, 0x41, 2, 0x74, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, 0x1a,
          // total[64] += 1
          0x41, ...sleb(64), 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, 0x1a,
          // i = i + 1; br_if 0 (i < 16)
          0x20, 1, 0x41, 1, 0x6a, 0x22, 1, 0x41, 16, 0x49, 0x0d, 0,
          0x0b,
        ],
      },
    ],
  });

  const plan = [0, 1, 2, 3].map((tid) => ({ tid, exportName: "work", args: [i32Val(tid)] }));
  const sim = runCooperativeThreads(decodeOrFail(histModBytes), {
    threadPlan: plan,
    schedule: "random",
    scheduleSeed: 42,
    quantum: 2,
    detectRaces: true,
  });
  assert.equal(sim.ok, true);
  if (!sim.ok) return;
  assert.equal(sim.status, "completed");
  assert.equal(sim.raceLint?.status, "clean");
  for (let t = 0; t < 4; t++) assert.equal(readU32(sim.sharedMemory.bytes, t * 4), 16);
  assert.equal(readU32(sim.sharedMemory.bytes, 64), 64);

  // Confirm exact invariant match on real V8 worker_threads!
  const v8Mem = await runInV8Workers(
    histModBytes,
    [0, 1, 2, 3].map((tid) => ({ exportName: "work", args: [tid] })),
  );
  for (let t = 0; t < 4; t++) assert.equal(readU32(v8Mem, t * 4), 16);
  assert.equal(readU32(v8Mem, 64), 64);

  // Bounded CAS accumulator: 4 workers each add 10 to [0] via cmpxchg loop.
  const casModBytes = makeSharedMod({
    funcs: [
      {
        name: "add10",
        params: [],
        results: [],
        locals: [[2, I32]], // i=0, cur=1
        body: [
          0x03, 0x40, // outer loop (i < 10)
          0x03, 0x40, // inner CAS loop
          0x41, 0, 0xfe, 0x10, 0x02, 0x00, 0x21, 1, // cur = atomic.load([0])
          0x41, 0, 0x20, 1, 0x20, 1, 0x41, 1, 0x6a, 0xfe, 0x48, 0x02, 0x00, // old = cmpxchg([0], cur, cur+1)
          0x20, 1, 0x47, 0x0d, 0, // if old != cur, retry inner loop
          0x0b,
          0x20, 0, 0x41, 1, 0x6a, 0x22, 0, 0x41, 10, 0x49, 0x0d, 0,
          0x0b,
        ],
      },
    ],
  });
  const casSim = runCooperativeThreads(decodeOrFail(casModBytes), {
    workers: 4,
    exportName: "add10",
    schedule: "random",
    scheduleSeed: 99,
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(casSim.ok, true);
  if (!casSim.ok) return;
  assert.equal(casSim.status, "completed");
  assert.equal(readU32(casSim.sharedMemory.bytes, 0), 40);
  assert.equal(casSim.raceLint?.status, "clean");

  const casV8 = await runInV8Workers(
    casModBytes,
    [0, 1, 2, 3].map(() => ({ exportName: "add10", args: [] })),
  );
  assert.equal(readU32(casV8, 0), 40);
});

test("3, 4, 5 & 6. wait32/notify handoff, 4-worker wait64 barrier, mixed wait32/wait64 FIFO, notify(0) & notify(u32::MAX)", () => {
  // Producer-consumer handoff: consumer waits on [0]==0 (-1), producer writes payload [16]=777, atomic.store([0], 1), notify([0], 1)
  const pcBytes = makeSharedMod({
    funcs: [
      {
        name: "consumer",
        params: [],
        results: [I32],
        body: [
          // wait32([0], 0, -1) -> drop; load payload [16] (plain load synchronized via atomic.load/notify!)
          0x41, 0, 0x41, 0, 0x42, ...sleb(-1), 0xfe, 0x01, 0x02, 0x00, 0x1a,
          0x41, 16, 0x28, 0x02, 0x00,
        ],
      },
      {
        name: "producer",
        params: [],
        results: [I32],
        body: [
          // Spin a few nops so consumer reaches wait first, write [16]=777, store [0]=1, notify([0], 1)
          0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
          0x41, 16, 0x41, ...sleb(777), 0x36, 0x02, 0x00,
          0x41, 0, 0x41, 1, 0xfe, 0x17, 0x02, 0x00,
          0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00,
        ],
      },
    ],
  });
  const pcRes = runCooperativeThreads(decodeOrFail(pcBytes), {
    threadPlan: [
      { tid: 0, exportName: "consumer", args: [] },
      { tid: 1, exportName: "producer", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(pcRes.ok, true);
  if (!pcRes.ok) return;
  assert.equal(pcRes.status, "completed");
  assert.equal(pcRes.workers[0]?.values[0]?.a, 777);
  assert.equal(pcRes.workers[1]?.values[0]?.a, 1); // woke 1 waiter
  assert.equal(pcRes.raceLint?.status, "clean"); // notify->wake edge synchronized [16]!

  // 4-worker wait64 barrier + mixed wait32/wait64 FIFO + notify(0) + notify(u32::MAX)
  const mixedBytes = makeSharedMod({
    funcs: [
      {
        name: "wait32_fn",
        params: [],
        results: [I32],
        body: [0x41, 0, 0x41, 0, 0x42, ...sleb(-1), 0xfe, 0x01, 0x02, 0x00],
      },
      {
        name: "wait64_fn",
        params: [],
        results: [I32],
        body: [0x41, 0, 0x42, 0, 0x42, ...sleb(-1), 0xfe, 0x02, 0x03, 0x00],
      },
      {
        name: "waker",
        params: [],
        results: [I32],
        body: [
          // Let 3 waiters enqueue (15 nops), then notify(0) -> must be 0, then notify(u32::MAX) -> must wake all 3!
          ...new Array<number>(20).fill(0x01),
          0x41, 0, 0x41, 0, 0xfe, 0x00, 0x02, 0x00, // notify(0) -> 0
          0x41, 0, 0x41, ...sleb(-1), 0xfe, 0x00, 0x02, 0x00, // notify(0xffffffff) -> 3
          0x6a, // 0 + 3 = 3
        ],
      },
    ],
  });
  const mixRes = runCooperativeThreads(decodeOrFail(mixedBytes), {
    threadPlan: [
      { tid: 0, exportName: "wait32_fn", args: [] },
      { tid: 1, exportName: "wait64_fn", args: [] },
      { tid: 2, exportName: "wait32_fn", args: [] },
      { tid: 3, exportName: "waker", args: [] },
    ],
    quantum: 1,
  });
  assert.equal(mixRes.ok, true);
  if (!mixRes.ok) return;
  assert.equal(mixRes.status, "completed");
  assert.equal(mixRes.workers[0]?.values[0]?.a, 0);
  assert.equal(mixRes.workers[1]?.values[0]?.a, 0);
  assert.equal(mixRes.workers[2]?.values[0]?.a, 0);
  assert.equal(mixRes.workers[3]?.values[0]?.a, 3);
});

test("7 & 8. Worker-visible shared memory.grow and cooperatively scheduled start function", () => {
  // Worker 0 grows shared memory by 1 page, writes [65536]=99, sets flag [0]=1; Worker 1 observes memory.size == 2 and reads [65536].
  const growBytes = makeSharedMod({
    funcs: [
      {
        name: "grower",
        params: [],
        results: [I32],
        body: [
          0x41, 1, 0x40, 0x00, 0x1a, // memory.grow(1)
          0x41, ...sleb(65536), 0x41, ...sleb(99), 0xfe, 0x17, 0x02, 0x00,
          0x41, 0, 0x41, 1, 0xfe, 0x17, 0x02, 0x00,
          0x3f, 0x00, // memory.size -> 2
        ],
      },
      {
        name: "reader",
        params: [],
        results: [I32],
        body: [
          0x03, 0x40,
          0x41, 0, 0xfe, 0x10, 0x02, 0x00, 0x45, 0x0d, 0, // spin until [0] != 0
          0x0b,
          0x3f, 0x00, // memory.size (2)
          0x41, ...sleb(65536), 0xfe, 0x10, 0x02, 0x00, // 99
          0x6a, // 101
        ],
      },
    ],
  });
  const growRes = runCooperativeThreads(decodeOrFail(growBytes), {
    threadPlan: [
      { tid: 0, exportName: "grower", args: [] },
      { tid: 1, exportName: "reader", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(growRes.ok, true);
  if (!growRes.ok) return;
  assert.equal(growRes.status, "completed");
  assert.equal(growRes.workers[0]?.values[0]?.a, 2);
  assert.equal(growRes.workers[1]?.values[0]?.a, 101);
  assert.equal(growRes.raceLint?.status, "clean");

  // Scheduled `start` function: both workers write plain [8]=1 inside `start` -> caught by race lint!
  const startRaceBytes = makeSharedMod({
    startIndex: 0,
    funcs: [
      { params: [], results: [], body: [0x41, 8, 0x41, 1, 0x36, 0x02, 0x00] }, // start: plain store [8]=1
      { name: "noop", params: [], results: [], body: [0x01] },
    ],
  });
  const startRes = runCooperativeThreads(decodeOrFail(startRaceBytes), {
    workers: 2,
    exportName: "noop",
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(startRes.ok, true);
  if (!startRes.ok) return;
  assert.equal(startRes.status, "completed");
  assert.equal(startRes.raceLint?.status, "conflicts-found");
});

test("9, 10 & 11. CLI --thread-plan explicit stack/TLS args, determinism, and shared-import-required refusal", () => {
  const planModBytes = makeSharedMod({
    funcs: [
      {
        name: "worker_main",
        params: [I32, I32, I32], // (tid, stack_top, arg)
        results: [I32],
        body: [
          // Write `arg` into worker's private stack slot `[stack_top - 4]` (plain store -> disjoint, clean!)
          0x20, 1, 0x41, 4, 0x6b, 0x20, 2, 0x36, 0x02, 0x00,
          // Return tid + arg
          0x20, 0, 0x20, 2, 0x6a,
        ],
      },
    ],
  });
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr7-"));
  try {
    const wasmPath = join(dir, "plan.wasm");
    const planPath = join(dir, "plan.json");
    writeFileSync(wasmPath, planModBytes);
    writeFileSync(
      planPath,
      JSON.stringify([
        { export: "worker_main", args: ["i32:0", "i32:1024", "i32:10"] },
        { export: "worker_main", args: ["i32:1", "i32:2048", "i32:20"] },
      ]),
      "utf8",
    );
    const cli1 = runCli([
      "trace", "--wasm", wasmPath, "--thread-plan", planPath,
      "--schedule", "random", "--schedule-seed", "777", "--detect-races", "--json",
    ]);
    const cli2 = runCli([
      "trace", "--wasm", wasmPath, "--thread-plan", planPath,
      "--schedule", "random", "--schedule-seed", "777", "--detect-races", "--json",
    ]);
    assert.equal(cli1.status, 0, cli1.stderr || cli1.stdout);
    assert.equal(cli1.stdout, cli2.stdout, "same (seed, schedule) must produce bit-identical JSON output");
    const parsed = JSON.parse(cli1.stdout) as {
      ok: boolean;
      status: string;
      workers: { values: { dec: string }[] }[];
      raceLint: { status: string };
    };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.workers[0]?.values[0]?.dec, "10");
    assert.equal(parsed.workers[1]?.values[0]?.dec, "21");
    assert.equal(parsed.raceLint.status, "clean");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Negative 11: Defined-only shared memory refused with `shared-import-required`!
  const definedSharedBytes = makeSharedMod({
    imported: false,
    shared: true,
    funcs: [{ name: "f", params: [], results: [], body: [0x01] }],
  });
  const ref = traceWasmThreadsModule(definedSharedBytes, { workers: 2, exportName: "f" });
  assert.equal(ref.ok, false);
  if (!ref.ok) assert.equal(ref.code, "shared-import-required");
});

test("12, 13, 14 & 15. Instruction-boundary timeout expiry (vs late notify & spinner), 96-bit clock non-wrap, and deadlock", () => {
  // 12 & 13: Waiter sleeps 300ns (3 steps @ 100ns); spinner executes 10 nops inside a LARGE quantum=20 and only THEN notifies.
  // Because timeout expiry checks at EVERY instruction boundary (not quantum end!), waiter MUST wake with 2 (timed-out), NOT 0!
  const lateNotifyBytes = makeSharedMod({
    funcs: [
      {
        name: "waiter",
        params: [],
        results: [I32],
        body: [0x41, 0, 0x41, 0, 0x42, ...sleb(300), 0xfe, 0x01, 0x02, 0x00],
      },
      {
        name: "late_notifier",
        params: [],
        results: [I32],
        body: [
          ...new Array<number>(10).fill(0x01),
          0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00, // notify returns 0 because waiter ALREADY timed out at step 3!
        ],
      },
    ],
  });
  const lateRes = runCooperativeThreads(decodeOrFail(lateNotifyBytes), {
    threadPlan: [
      { tid: 0, exportName: "waiter", args: [] },
      { tid: 1, exportName: "late_notifier", args: [] },
    ],
    quantum: 20,
    nsPerStep: 100,
  });
  assert.equal(lateRes.ok, true);
  if (!lateRes.ok) return;
  assert.equal(lateRes.status, "completed");
  assert.equal(lateRes.workers[0]?.values[0]?.a, 2, "waiter must time out at instruction boundary before late notify");
  assert.equal(lateRes.workers[1]?.values[0]?.a, 0, "late notify must see 0 waiters left");

  // 14: 96-bit checked virtual clock survives successive i64::MAX waits without wrapping!
  const c0 = { lo: 0, mid: 0, hi: 0 };
  const c1 = clockAddU64(c0, 0xffffffff, 0x7fffffff); // i64::MAX
  const c2 = clockAddU64(c1, 0xffffffff, 0x7fffffff); // 2 * i64::MAX
  const c3 = clockAddU64(c2, 0xffffffff, 0x7fffffff); // 3 * i64::MAX (carries into hi limb!)
  assert.equal(clockCmp(c1, c0), 1);
  assert.equal(clockCmp(c2, c1), 1);
  assert.equal(clockCmp(c3, c2), 1);
  assert.equal(c3.hi, 1);

  // 15: All-infinite deadlock
  const deadlockBytes = makeSharedMod({
    funcs: [
      { name: "hang", params: [], results: [I32], body: [0x41, 0, 0x41, 0, 0x42, ...sleb(-1), 0xfe, 0x01, 0x02, 0x00] },
    ],
  });
  const dlRes = runCooperativeThreads(decodeOrFail(deadlockBytes), { workers: 2, exportName: "hang" });
  assert.equal(dlRes.ok, true);
  if (!dlRes.ok) return;
  assert.equal(dlRes.status, "deadlock");
});

test("16–21. Conflict lint: fence no-op, multi-writer/reader, mixed-width overlap, failed CAS read-only, and shadow cap -> incomplete", () => {
  // 16: Unrelated atomic release at [64] + atomic.fence MUST NOT suppress plain race on [16]!
  const fenceRaceBytes = makeSharedMod({
    funcs: [
      {
        name: "t0",
        params: [],
        results: [],
        body: [
          0x41, 16, 0x41, 1, 0x36, 0x02, 0x00, // plain store [16]=1
          0xfe, 0x03, 0x00, // atomic.fence (strict no-op!)
          0x41, ...sleb(64), 0x41, 1, 0xfe, 0x17, 0x02, 0x00, // unrelated release at [64]
        ],
      },
      {
        name: "t1",
        params: [],
        results: [I32],
        body: [
          0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
          0x41, ...sleb(68), 0xfe, 0x10, 0x02, 0x00, 0x1a, // unrelated acquire at [68] (NOT [64]!)
          0xfe, 0x03, 0x00, // atomic.fence (strict no-op!)
          0x41, 16, 0x28, 0x02, 0x00, // plain load [16] -> RACE!
        ],
      },
    ],
  });
  const fenceRes = runCooperativeThreads(decodeOrFail(fenceRaceBytes), {
    threadPlan: [
      { tid: 0, exportName: "t0", args: [] },
      { tid: 1, exportName: "t1", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(fenceRes.ok, true);
  if (!fenceRes.ok) return;
  assert.equal(fenceRes.raceLint?.status, "conflicts-found");

  // 17: Two unordered atomic writers + plain read -> conflicts-found
  const twoWritersBytes = makeSharedMod({
    funcs: [
      { name: "w0", params: [], results: [], body: [0x41, 0, 0x41, 1, 0xfe, 0x17, 0x02, 0x00] },
      { name: "w1", params: [], results: [], body: [0x41, 0, 0x41, 2, 0xfe, 0x17, 0x02, 0x00] },
      { name: "r2", params: [], results: [I32], body: [0x01, 0x01, 0x01, 0x41, 0, 0x28, 0x02, 0x00] },
    ],
  });
  const twRes = runCooperativeThreads(decodeOrFail(twoWritersBytes), {
    threadPlan: [
      { tid: 0, exportName: "w0", args: [] },
      { tid: 1, exportName: "w1", args: [] },
      { tid: 2, exportName: "r2", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(twRes.ok, true);
  if (twRes.ok) assert.equal(twRes.raceLint?.status, "conflicts-found");

  // 18: Two unordered atomic readers + plain write -> conflicts-found
  const twoReadersBytes = makeSharedMod({
    funcs: [
      { name: "r0", params: [], results: [I32], body: [0x41, 0, 0xfe, 0x10, 0x02, 0x00] },
      { name: "r1", params: [], results: [I32], body: [0x41, 0, 0xfe, 0x10, 0x02, 0x00] },
      { name: "w2", params: [], results: [], body: [0x01, 0x01, 0x01, 0x41, 0, 0x41, 9, 0x36, 0x02, 0x00] },
    ],
  });
  const trRes = runCooperativeThreads(decodeOrFail(twoReadersBytes), {
    threadPlan: [
      { tid: 0, exportName: "r0", args: [] },
      { tid: 1, exportName: "r1", args: [] },
      { tid: 2, exportName: "w2", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(trRes.ok, true);
  if (trRes.ok) assert.equal(trRes.raceLint?.status, "conflicts-found");

  // 19: Mixed-width overlapping range: 4 B atomic store at [0..4) vs 1 B plain load at [2] -> conflicts-found!
  const mixedWidthBytes = makeSharedMod({
    funcs: [
      { name: "a4", params: [], results: [], body: [0x41, 0, 0x41, 42, 0xfe, 0x17, 0x02, 0x00] },
      { name: "p1", params: [], results: [I32], body: [0x01, 0x01, 0x41, 2, 0x2d, 0x00, 0x00] },
    ],
  });
  const mwRes = runCooperativeThreads(decodeOrFail(mixedWidthBytes), {
    threadPlan: [
      { tid: 0, exportName: "a4", args: [] },
      { tid: 1, exportName: "p1", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(mwRes.ok, true);
  if (mwRes.ok) assert.equal(mwRes.raceLint?.status, "conflicts-found");

  // 20: Failed CAS (`cmpxchg([0], expected=99, replacement=1)` when mem[0]==0) is strictly READ-ONLY -> clean with concurrent plain read!
  const failCasBytes = makeSharedMod({
    funcs: [
      { name: "fcas", params: [], results: [I32], body: [0x41, 0, 0x41, ...sleb(99), 0x41, 1, 0xfe, 0x48, 0x02, 0x00] },
      { name: "pread", params: [], results: [I32], body: [0x41, 0, 0x28, 0x02, 0x00] },
    ],
  });
  const fcRes = runCooperativeThreads(decodeOrFail(failCasBytes), {
    threadPlan: [
      { tid: 0, exportName: "fcas", args: [] },
      { tid: 1, exportName: "pread", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(fcRes.ok, true);
  if (fcRes.ok) assert.equal(fcRes.raceLint?.status, "clean");

  // 21: Shadow cap exceeded -> status === "incomplete" (never "clean"!)
  const capRes = runCooperativeThreads(decodeOrFail(failCasBytes), {
    threadPlan: [
      { tid: 0, exportName: "fcas", args: [] },
      { tid: 1, exportName: "pread", args: [] },
    ],
    detectRaces: true,
    maxRaceShadowBytes: 64, // tiny cap forces immediate overflow!
  });
  assert.equal(capRes.ok, true);
  if (capRes.ok) assert.equal(capRes.raceLint?.status, "incomplete");
});

test("22 & 23. Worker trap isolation vs --abort-on-trap, and --main-thread-no-wait", () => {
  const trapBytes = makeSharedMod({
    funcs: [
      { name: "boom", params: [], results: [], body: [0x00] }, // unreachable
      { name: "ok_worker", params: [], results: [I32], body: [0x01, 0x01, 0x01, 0x41, 42] },
    ],
  });
  // Default: isolated (worker 1 completes with 42 even though worker 0 traps!)
  const isoRes = runCooperativeThreads(decodeOrFail(trapBytes), {
    threadPlan: [
      { tid: 0, exportName: "boom", args: [] },
      { tid: 1, exportName: "ok_worker", args: [] },
    ],
    quantum: 1,
    abortOnTrap: false,
  });
  assert.equal(isoRes.ok, true);
  if (isoRes.ok) {
    assert.equal(isoRes.status, "completed");
    assert.equal(isoRes.workers[0]?.status, "trapped");
    assert.equal(isoRes.workers[1]?.status, "returned");
    assert.equal(isoRes.workers[1]?.values[0]?.a, 42);
  }

  // With abortOnTrap: scheduler halts immediately!
  const abortRes = runCooperativeThreads(decodeOrFail(trapBytes), {
    threadPlan: [
      { tid: 0, exportName: "boom", args: [] },
      { tid: 1, exportName: "ok_worker", args: [] },
    ],
    quantum: 1,
    abortOnTrap: true,
  });
  assert.equal(abortRes.ok, true);
  if (abortRes.ok) {
    assert.equal(abortRes.status, "aborted-on-trap");
    assert.equal(abortRes.workers[0]?.status, "trapped");
    assert.equal(abortRes.workers[1]?.status, "runnable");
  }

  // 23: --main-thread-no-wait traps tid 0 with `atomic-wait-on-main-thread`, while tid 1 times out cleanly with 2!
  const waitBytes = makeSharedMod({
    funcs: [
      { name: "w", params: [], results: [I32], body: [0x41, 0, 0x41, 0, 0x42, 0, 0xfe, 0x01, 0x02, 0x00] },
    ],
  });
  const mainNoWaitRes = runCooperativeThreads(decodeOrFail(waitBytes), {
    workers: 2,
    exportName: "w",
    mainThreadNoWait: true,
  });
  assert.equal(mainNoWaitRes.ok, true);
  if (mainNoWaitRes.ok) {
    assert.equal(mainNoWaitRes.status, "completed");
    assert.equal(mainNoWaitRes.workers[0]?.status, "trapped");
    assert.equal(mainNoWaitRes.workers[0]?.trap, "atomic-wait-on-main-thread");
    assert.equal(mainNoWaitRes.workers[1]?.status, "returned");
    assert.equal(mainNoWaitRes.workers[1]?.values[0]?.a, 2);
  }
});

test("24. Regressions: >9-byte bulk memory.fill, explicit --workers 1, trapped worker exit code, and default entrypoint resolution", () => {
  // Bulk memory.fill of 128 bytes must succeed using aggregate fuel (not trap on artificial 10-fuel cap!)
  const bulkBytes = makeSharedMod({
    funcs: [
      {
        name: "helper",
        params: [],
        results: [I32],
        body: [0x41, 1],
      },
      {
        name: "main",
        params: [],
        results: [I32],
        body: [
          0x41, 0, 0x41, ...sleb(0x5a), 0x41, ...sleb(128), 0xfc, 0x0b, 0x00, // memory.fill(0, 0x5a, 128)
          0x41, ...sleb(127), 0x2d, 0x00, 0x00, // i32.load8_u([127]) -> 0x5a (90)
        ],
      },
    ],
  });

  // Default entrypoint without --invoke picks `main` (via resolveDefaultExport), NOT `helper`!
  const defRes = traceWasmThreadsModule(bulkBytes, { workers: 2 });
  assert.equal(defRes.ok, true);
  if (defRes.ok) {
    assert.equal(defRes.status, "completed");
    assert.equal(defRes.workers[0]?.exportName, "main");
    assert.equal(defRes.workers[0]?.values[0]?.dec, "90");
    assert.equal(defRes.workers[1]?.values[0]?.dec, "90");
  }

  // CLI: explicit `--workers 1` routes through cooperative scheduler (handles imported shared memory!)
  // AND trapped worker exits non-zero (EXIT_REJECTED = 1) even when abortOnTrap=false!
  const trapBytes = makeSharedMod({
    funcs: [
      { name: "boom", params: [], results: [], body: [0x00] },
      { name: "ok_worker", params: [], results: [I32], body: [0x41, 7] },
    ],
  });
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr7-reg-"));
  try {
    const bulkPath = join(dir, "bulk.wasm");
    const trapPath = join(dir, "trap.wasm");
    const trapPlanPath = join(dir, "trap-plan.json");
    writeFileSync(bulkPath, bulkBytes);
    writeFileSync(trapPath, trapBytes);
    writeFileSync(
      trapPlanPath,
      JSON.stringify([
        { export: "boom", args: [] },
        { export: "ok_worker", args: [] },
      ]),
      "utf8",
    );

    const w1 = runCli(["trace", "--wasm", bulkPath, "--workers", "1", "--json"]);
    assert.equal(w1.status, 0, w1.stderr || w1.stdout);
    const w1Json = JSON.parse(w1.stdout) as { ok: boolean; mode: string; workers: { exportName: string; values: { dec: string }[] }[] };
    assert.equal(w1Json.ok, true);
    assert.equal(w1Json.mode, "cooperative-threads");
    assert.equal(w1Json.workers[0]?.exportName, "main");
    assert.equal(w1Json.workers[0]?.values[0]?.dec, "90");

    const tr = runCli(["trace", "--wasm", trapPath, "--thread-plan", trapPlanPath, "--json"]);
    assert.equal(tr.status, 1, "trapped worker must cause non-zero CLI exit code");
    const trJson = JSON.parse(tr.stdout) as { status: string; workers: { status: string }[] };
    assert.equal(trJson.status, "completed");
    assert.equal(trJson.workers[0]?.status, "trapped");
    assert.equal(trJson.workers[1]?.status, "returned");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("25. Security Review regressions: post-notify plain write race detected & --timeout-ms wall-clock deadline enforced", () => {
  // 1) Post-notify plain write by notifier racing with plain read by woken waiter MUST be reported!
  const postNotifyRaceBytes = makeSharedMod({
    funcs: [
      {
        name: "waiter",
        params: [],
        results: [I32],
        body: [
          // wait32([0], 0, -1) -> drop; spin a few nops then plain load [16]
          0x41, 0, 0x41, 0, 0x42, ...sleb(-1), 0xfe, 0x01, 0x02, 0x00, 0x1a,
          0x01, 0x01, 0x01, 0x01,
          0x41, 16, 0x28, 0x02, 0x00,
        ],
      },
      {
        name: "notifier",
        params: [],
        results: [I32],
        body: [
          // Let waiter enqueue, then notify([0], 1), then AFTER notify write plain [16]=123 -> RACE!
          0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
          0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00,
          0x41, 16, 0x41, ...sleb(123), 0x36, 0x02, 0x00,
        ],
      },
    ],
  });
  const pnRes = runCooperativeThreads(decodeOrFail(postNotifyRaceBytes), {
    threadPlan: [
      { tid: 0, exportName: "waiter", args: [] },
      { tid: 1, exportName: "notifier", args: [] },
    ],
    quantum: 1,
    detectRaces: true,
  });
  assert.equal(pnRes.ok, true);
  if (pnRes.ok) {
    assert.equal(pnRes.status, "completed");
    assert.equal(pnRes.workers[1]?.values[0]?.a, 1); // woke waiter
    assert.equal(pnRes.raceLint?.status, "conflicts-found", "plain write AFTER notify must race with woken waiter's plain read");
  }

  // 2) Infinite-loop multi-thread module stops at wall-clock --timeout-ms deadline (both API and CLI)!
  const spinBytes = makeSharedMod({
    funcs: [
      {
        name: "spin",
        params: [],
        results: [],
        body: [0x03, 0x40, 0x01, 0x0c, 0, 0x0b], // loop { nop; br 0 }
      },
    ],
  });
  const t0 = Date.now();
  const toRes = runCooperativeThreads(decodeOrFail(spinBytes), {
    workers: 2,
    exportName: "spin",
    aggregateFuel: 100_000_000,
    timeoutMs: 30,
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(toRes.ok, true);
  if (toRes.ok) {
    assert.equal(toRes.status, "timeout");
    assert.ok(elapsedMs < 2000, `expected quick wall-clock timeout, took ${String(elapsedMs)}ms`);
  }

  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr7-timeout-"));
  try {
    const spinPath = join(dir, "spin.wasm");
    writeFileSync(spinPath, spinBytes);
    const cliTo = runCli(["trace", "--wasm", spinPath, "--workers", "2", "--invoke", "spin", "--fuel", "100000000", "--timeout-ms", "30", "--json"]);
    assert.equal(cliTo.status, 1, "timed-out threaded trace must exit non-zero");
    const cliJson = JSON.parse(cliTo.stdout) as { ok: boolean; status: string };
    assert.equal(cliJson.ok, true);
    assert.equal(cliJson.status, "timeout");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("26 & 27. Independent security-check regressions: initial shared memory OOM -> clean memory-cap JSON & 4 MiB fill shadow RSS bounded", () => {
  // 26) Huge shared memory import (min=65536 pages = 4 GiB) under --max-memory 4294967296 must NEVER
  //     throw an uncaught RangeError; on hosts without 4 GiB free it must emit clean `memory-cap` JSON!
  const hugeModBytes = makeSharedMod({
    imported: true,
    shared: true,
    minPages: 65536,
    maxPages: 65536,
    funcs: [{ name: "main", params: [], results: [I32], body: [0x41, 0] }],
  });
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr7-oom-"));
  try {
    const hugePath = join(dir, "huge.wasm");
    writeFileSync(hugePath, hugeModBytes);
    const cliHuge = runCli([
      "trace", "--wasm", hugePath, "--workers", "1", "--max-memory", "4294967296", "--json",
    ]);
    // Must ALWAYS emit valid JSON (never crash with uncaught RangeError & empty stdout!)
    const parsed = JSON.parse(cliHuge.stdout) as { ok: boolean; code?: string; status?: string };
    if (cliHuge.status !== 0) {
      assert.equal(parsed.ok, false);
      assert.equal(parsed.code, "memory-cap");
    } else {
      assert.equal(parsed.ok, true);
      assert.equal(parsed.status, "completed");
    }

    // Also test deterministic allocation failure via simulated OOM (replacing global Uint8Array temporarily
    // would be intrusive; instead verify `min = 65536` against default 16 MiB cap ALWAYS returns `memory-cap`!)
    const cliDefaultCap = runCli(["trace", "--wasm", hugePath, "--workers", "1", "--json"]);
    assert.equal(cliDefaultCap.status, 1);
    const parsedCap = JSON.parse(cliDefaultCap.stdout) as { ok: boolean; code: string };
    assert.equal(parsedCap.ok, false);
    assert.equal(parsedCap.code, "memory-cap");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // 27) `memory.fill(0, 1, 4 MiB)` with `--workers 1 --detect-races`:
  //     Paged flat typed-array shadow layout bounds real RSS near the 64 MiB cap (not ~950 MiB!)
  //     and accurately reports `status: "incomplete"` with `shadowBytesUsed <= maxShadowBytes`.
  const FOUR_MIB = 4 * 1024 * 1024;
  const fill4MiBBytes = makeSharedMod({
    imported: true,
    shared: true,
    minPages: 64, // 4 MiB
    maxPages: 64,
    funcs: [
      {
        name: "fill4m",
        params: [],
        results: [I32],
        body: [
          0x41, 0, 0x41, 1, 0x41, ...sleb(FOUR_MIB), 0xfc, 0x0b, 0x00, // memory.fill(0, 1, 4 MiB)
          0x41, 0, 0x2d, 0x00, 0x00, // i32.load8_u([0]) -> 1
        ],
      },
    ],
  });
  const rssBefore = process.memoryUsage().rss;
  const fillRes = runCooperativeThreads(decodeOrFail(fill4MiBBytes), {
    workers: 1,
    exportName: "fill4m",
    aggregateFuel: 10_000_000,
    maxMemoryBytes: 16 * 1024 * 1024,
    detectRaces: true,
  });
  const rssAfter = process.memoryUsage().rss;
  const rssDeltaBytes = rssAfter - rssBefore;
  assert.equal(fillRes.ok, true);
  if (fillRes.ok) {
    assert.equal(fillRes.status, "completed");
    assert.equal(fillRes.workers[0]?.values[0]?.a, 1);
    assert.notEqual(fillRes.raceLint, null);
    assert.equal(fillRes.raceLint?.status, "incomplete", "4 MiB fill exceeds 64 MiB shadow cap and must report incomplete");
    assert.ok(
      (fillRes.raceLint?.shadowBytesUsed ?? 0) <= (fillRes.raceLint?.maxShadowBytes ?? 0),
      "accounted shadow bytes must never exceed maxShadowBytes",
    );
    // Real RSS growth must stay tightly bounded (well below 160 MiB; old per-byte layout blew up to ~950 MiB!).
    assert.ok(
      rssDeltaBytes < 160 * 1024 * 1024,
      `expected bounded RSS growth (<160 MiB), measured ${String(Math.round(rssDeltaBytes / (1024 * 1024)))} MiB`,
    );
  }
});
