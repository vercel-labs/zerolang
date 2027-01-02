import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { runWasmThreadsDporTest } from "../src/wasm/test-threads.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function lebU32(n: number): number[] {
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

function section(id: number, payload: number[]): number[] {
  return [id, ...lebU32(payload.length), ...payload];
}

function vec(items: number[][]): number[] {
  const out: number[] = [...lebU32(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function encodeStr(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...lebU32(bytes.length), ...bytes];
}

/** Builds a shared-memory WASM module importing `env.memory` (shared, 1..1 page) and exporting `worker(tid: i32)`. */
function buildSharedImportedWorker(body: number[]): Uint8Array {
  const I32 = 0x7f;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x00]]));
  // Import env.memory: flags=3 (has_max | shared), min=1, max=1
  const importSec = section(2, vec([[...encodeStr("env"), ...encodeStr("memory"), 0x02, 0x03, 0x01, 0x01]]));
  const funcSec = section(3, [0x01, 0x00]);
  const expSec = section(7, vec([[...encodeStr("worker"), 0x00, 0x00]]));
  const inner = [0x00, ...body, 0x0b];
  const codeSec = section(10, vec([[...lebU32(inner.length), ...inner]]));
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...expSec,
    ...codeSec,
  ]);
}

test("P4.6 DPOR: disjoint per-thread memory explores 1 schedule and labels bounded dynamic evidence", () => {
  // worker(tid): store (tid + 1) at byte offset tid * 4 (completely disjoint across threads!)
  const disjointMod = buildSharedImportedWorker([
    0x20, 0x00,       // local.get 0 (tid)
    0x41, 0x04,       // i32.const 4
    0x6c,             // i32.mul -> tid * 4
    0x20, 0x00,       // local.get 0
    0x41, 0x01,       // i32.const 1
    0x6a,             // i32.add
    0x36, 0x02, 0x00, // i32.store align=2 offset=0
  ]);

  const r1 = runWasmThreadsDporTest(disjointMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 16 },
    maxSchedules: 32,
  });
  assert.equal(r1.ok, true, r1.message);
  assert.equal(r1.code, "dpor-clean");
  assert.equal(r1.checks_race_freedom, false);
  assert.equal(r1.exploration_bounded, true);
  assert.equal(r1.exhausted, true);
  assert.equal(r1.schedules_explored, 1, "DPOR must explore exactly 1 schedule for disjoint memory accesses");
  assert.equal(r1.race_found, false);
  assert.equal(r1.output_mismatch_found, false);

  // Determinism: second run produces identical JSON
  const r2 = runWasmThreadsDporTest(disjointMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 16 },
    maxSchedules: 32,
  });
  assert.deepEqual(r1, r2);
});

test("P4.6 DPOR: catches non-atomic counter data race & lost-update mismatch, and accepts atomic RMW counter", () => {
  // Non-atomic counter race: mem[0] = mem[0] + 1
  const racingMod = buildSharedImportedWorker([
    0x41, 0x00,       // i32.const 0 (addr)
    0x41, 0x00,       // i32.const 0 (addr)
    0x28, 0x02, 0x00, // i32.load
    0x41, 0x01,       // i32.const 1
    0x6a,             // i32.add
    0x36, 0x02, 0x00, // i32.store
  ]);

  const raceRep = runWasmThreadsDporTest(racingMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 4 },
    maxSchedules: 32,
  });
  assert.equal(raceRep.ok, false);
  assert.equal(raceRep.checks_race_freedom, false);
  assert.equal(raceRep.exploration_bounded, true);
  assert.equal(raceRep.race_found, true, "DPOR must detect the non-atomic counter race");
  assert.equal(raceRep.output_mismatch_found, true, "DPOR must flip the interleaving to expose the lost update");
  assert.ok(Array.isArray(raceRep.witness_schedule) && raceRep.witness_schedule.length > 0);
  assert.ok(raceRep.first_race !== null);

  // Atomic counter: i32.atomic.rmw.add(0, 1); drop
  const atomicMod = buildSharedImportedWorker([
    0x41, 0x00,             // i32.const 0
    0x41, 0x01,             // i32.const 1
    0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add
    0x1a,                   // drop
  ]);
  const atomicRep = runWasmThreadsDporTest(atomicMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 4 },
    maxSchedules: 32,
  });
  assert.equal(atomicRep.ok, true, atomicRep.message);
  assert.equal(atomicRep.checks_race_freedom, false);
  assert.equal(atomicRep.exploration_bounded, true);
  assert.equal(atomicRep.race_found, false);
  assert.equal(atomicRep.output_mismatch_found, false);

  // CLI end-to-end: `zero test --wasm ... --threads 2 --explore-races --max-schedules 32`
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dpor-cli-"));
  try {
    const racePath = join(dir, "race.wasm");
    const atomicPath = join(dir, "atomic.wasm");
    writeFileSync(racePath, racingMod);
    writeFileSync(atomicPath, atomicMod);

    const cliRace = spawnSync(
      process.execPath,
      [
        join(ROOT, "src", "cli.ts"),
        "test",
        "--wasm", racePath,
        "--threads", "2",
        "--mem-dump", "0:4",
        "--explore-races",
        "--max-schedules", "32",
      ],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(cliRace.status, 1, "CLI --explore-races must exit 1 on racing module");
    const raceJson = JSON.parse(cliRace.stdout) as { race_found: boolean; checks_race_freedom: boolean; exploration_bounded: boolean };
    assert.equal(raceJson.race_found, true);
    assert.equal(raceJson.checks_race_freedom, false);
    assert.equal(raceJson.exploration_bounded, true);

    const cliAtomic = spawnSync(
      process.execPath,
      [
        join(ROOT, "src", "cli.ts"),
        "test",
        "--wasm", atomicPath,
        "--threads", "2",
        "--mem-dump", "0:4",
        "--explore-races",
        "--max-schedules", "32",
      ],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(cliAtomic.status, 0, cliAtomic.stdout + cliAtomic.stderr);
    const atomicJson = JSON.parse(cliAtomic.stdout) as { ok: boolean; checks_race_freedom: boolean; exploration_bounded: boolean };
    assert.equal(atomicJson.ok, true);
    assert.equal(atomicJson.checks_race_freedom, false);
    assert.equal(atomicJson.exploration_bounded, true);

    // Negative CLI control: --explore-races without --threads exits 2
    const noThreads = spawnSync(
      process.execPath,
      [join(ROOT, "src", "cli.ts"), "test", "--explore-races"],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(noThreads.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("PR #1058 review & security regressions: trap/fuel/oob-dump fail closed, CAS generates schedules, wasm-features forwarded, and maxSchedules=1 stays bounded", () => {
  // 1. Trapping worker (`unreachable`) must fail closed (never dpor-clean)
  const trapMod = buildSharedImportedWorker([0x00]); // unreachable
  const trapRep = runWasmThreadsDporTest(trapMod, { threadCounts: [2], exportName: "worker", maxSchedules: 8 });
  assert.equal(trapRep.ok, false);
  assert.equal(trapRep.code, "dpor-worker-error");

  // 2. Out-of-fuel schedule must fail closed (never dpor-clean)
  const spinMod = buildSharedImportedWorker([
    0x03, 0x40, // loop
    0x0c, 0x00, // br 0
    0x0b,       // end
  ]);
  const oofRep = runWasmThreadsDporTest(spinMod, { threadCounts: [2], exportName: "worker", fuel: 10, maxSchedules: 4 });
  assert.equal(oofRep.ok, false);
  assert.equal(oofRep.code, "dpor-worker-error");

  // 3. Out-of-bounds --mem-dump must fail closed (never truncated/empty clean)
  const disjointMod = buildSharedImportedWorker([0x01]); // nop
  const oobRep = runWasmThreadsDporTest(disjointMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 65536, len: 4 },
    maxSchedules: 4,
  });
  assert.equal(oobRep.ok, false);
  assert.equal(oobRep.code, "dpor-worker-error");

  // 4. Successful atomic CAS (`i32.atomic.rmw.cmpxchg`) is treated as a write and explores alternative schedules
  // Each thread runs: cmpxchg(addr=0, expected=0, replacement=tid + 1); drop
  // Schedule A: tid 0 wins (mem[0] = 1). Schedule B: tid 1 wins (mem[0] = 2) -> output_mismatch_found!
  const casMod = buildSharedImportedWorker([
    0x41, 0x00,             // addr = 0
    0x41, 0x00,             // expected = 0
    0x20, 0x00,             // local.get 0 (tid)
    0x41, 0x01,             // i32.const 1
    0x6a,                   // i32.add -> tid + 1
    0xfe, 0x48, 0x02, 0x00, // i32.atomic.rmw.cmpxchg
    0x1a,                   // drop
  ]);
  const casRep = runWasmThreadsDporTest(casMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 4 },
    maxSchedules: 16,
  });
  assert.equal(casRep.ok, false);
  assert.equal(casRep.output_mismatch_found, true, "CAS-only race must explore both winner orders and catch output mismatch");
  assert.ok(casRep.schedules_explored >= 2);

  // 5. --wasm-features forwarding: opt-in return_call (tailCall) accepted when enabled, rejected when disabled
  const secTc = (id: number, body: number[]): number[] => [id, body.length, ...body];
  const tcMod = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...secTc(1, [2, 0x60, 1, 0x7f, 0, 0x60, 0, 0]),
    ...secTc(2, [1, 3, 0x65, 0x6e, 0x76, 3, 0x6d, 0x65, 0x6d, 0x02, 0x03, 1, 1]),
    ...secTc(3, [2, 0, 1]),
    ...secTc(7, [1, 6, 0x77, 0x6f, 0x72, 0x6b, 0x65, 0x72, 0x00, 0]),
    ...secTc(10, [2, 4, 0, 0x12, 0x01, 0x0b, 2, 0, 0x0b]), // worker: return_call 1; helper: nop/end
  ]);
  const tcOff = runWasmThreadsDporTest(tcMod, { threadCounts: [2], exportName: "worker", maxSchedules: 4 });
  assert.equal(tcOff.ok, false);
  const tcOn = runWasmThreadsDporTest(tcMod, {
    threadCounts: [2],
    exportName: "worker",
    maxSchedules: 4,
    features: { tailCall: true, relaxedSimd: false, wideArithmetic: false },
  });
  assert.equal(tcOn.ok, true, tcOn.message);

  // 6. Security regression (bounded prefix/history on maxSchedules=1 with many shared-memory writes)
  // Tiny loop writing shared mem[0] 500 times per thread (1000 cross-thread events).
  // With maxSchedules=1, exploration must finish rapidly with schedules_explored=1, exhausted=false, and zero prefix bloat.
  const loopWriteBody: number[] = [
    // 1 local of i32 (local 1 = counter)
    0x41, 0xf4, 0x03, // i32.const 500
    0x21, 0x01,       // local.set 1
    0x03, 0x40,       // loop
    0x41, 0x00,       // i32.const 0
    0x41, 0x01,       // i32.const 1
    0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add
    0x1a,             // drop
    0x20, 0x01,       // local.get 1
    0x41, 0x01,       // i32.const 1
    0x6b,             // i32.sub
    0x22, 0x01,       // local.tee 1
    0x0d, 0x00,       // br_if 0
    0x0b,             // end
  ];
  // Build minimal shared-memory module with 1 i32 local
  const sec = (id: number, body: number[]): number[] => [id, body.length, ...body];
  const loopMod = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 1, 0x7f, 0]),
    ...sec(2, [1, 3, 0x65, 0x6e, 0x76, 3, 0x6d, 0x65, 0x6d, 0x02, 0x03, 1, 1]),
    ...sec(3, [1, 0]),
    ...sec(7, [1, 6, 0x77, 0x6f, 0x72, 0x6b, 0x65, 0x72, 0x00, 0]),
    ...sec(10, [1, loopWriteBody.length + 4, 1, 1, 0x7f, ...loopWriteBody, 0x0b]),
  ]);
  const t0 = Date.now();
  const boundedRep = runWasmThreadsDporTest(loopMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 4 },
    maxSchedules: 1,
    timeoutMs: 5000,
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(boundedRep.ok, true, boundedRep.message);
  assert.equal(boundedRep.schedules_explored, 1);
  assert.equal(boundedRep.exhausted, false, "maxSchedules=1 with conflicting atomic writes must not claim exhausted=true");
  assert.ok(elapsedMs < 3000, `maxSchedules=1 bounded exploration took too long: ${String(elapsedMs)}ms`);
});

test("P4.6 DPOR: timeoutMs < 0 disables scheduler timeout while timeoutMs === 0 fails closed with timeout", () => {
  const disjointMod = buildSharedImportedWorker([
    0x20, 0x00,       // local.get 0 (tid)
    0x41, 0x04,       // i32.const 4
    0x6c,             // i32.mul -> tid * 4
    0x20, 0x00,       // local.get 0
    0x41, 0x01,       // i32.const 1
    0x6a,             // i32.add
    0x36, 0x02, 0x00, // i32.store align=2 offset=0
  ]);

  const noTimeoutRep = runWasmThreadsDporTest(disjointMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 16 },
    maxSchedules: 32,
    timeoutMs: -1,
  });
  assert.equal(noTimeoutRep.ok, true, noTimeoutRep.message);
  assert.equal(noTimeoutRep.code, "dpor-clean");
  assert.equal(noTimeoutRep.schedules_explored, 1);
  assert.equal(noTimeoutRep.exhausted, true);

  const zeroTimeoutRep = runWasmThreadsDporTest(disjointMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 16 },
    maxSchedules: 32,
    timeoutMs: 0,
  });
  assert.equal(zeroTimeoutRep.ok, false);
  assert.equal(zeroTimeoutRep.code, "dpor-worker-error");
  assert.match(zeroTimeoutRep.message, /timeout/i);

  // Backtrack generation with > 1,024 event-pair comparisons must also honor timeoutMs: -1.
  const loopWriteBody: number[] = [
    0x41, 0x3c,             // i32.const 60 (120 shared writes across 2 threads -> >1,024 pairs)
    0x21, 0x01,             // local.set 1
    0x03, 0x40,             // loop
    0x41, 0x00,             // i32.const 0
    0x41, 0x01,             // i32.const 1
    0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add
    0x1a,                   // drop
    0x20, 0x01,             // local.get 1
    0x41, 0x01,             // i32.const 1
    0x6b,                   // i32.sub
    0x22, 0x01,             // local.tee 1
    0x0d, 0x00,             // br_if 0
    0x0b,                   // end
  ];
  const sec = (id: number, body: number[]): number[] => [id, body.length, ...body];
  const manyEventsMod = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 1, 0x7f, 0]),
    ...sec(2, [1, 3, 0x65, 0x6e, 0x76, 3, 0x6d, 0x65, 0x6d, 0x02, 0x03, 1, 1]),
    ...sec(3, [1, 0]),
    ...sec(7, [1, 6, 0x77, 0x6f, 0x72, 0x6b, 0x65, 0x72, 0x00, 0]),
    ...sec(10, [1, loopWriteBody.length + 4, 1, 1, 0x7f, ...loopWriteBody, 0x0b]),
  ]);
  const manyEventsNoTimeout = runWasmThreadsDporTest(manyEventsMod, {
    threadCounts: [2],
    exportName: "worker",
    memDump: { offset: 0, len: 4 },
    maxSchedules: 2,
    timeoutMs: -1,
  });
  assert.equal(manyEventsNoTimeout.ok, true, manyEventsNoTimeout.message);
  assert.equal(manyEventsNoTimeout.code, "dpor-clean");
  assert.equal(manyEventsNoTimeout.schedules_explored, 2);
});
