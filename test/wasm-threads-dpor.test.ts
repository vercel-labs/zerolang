import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runWasmThreadsDporTest } from "../src/wasm/test-threads.ts";

const ROOT = new URL("..", import.meta.url).pathname;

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
