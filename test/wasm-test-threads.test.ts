import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  parseThreadCountsList,
  runWasmThreadsDeterminismTest,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

const I32 = 0x7f;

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
  name: string;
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
  funcs: FnSpec[];
}): Uint8Array {
  const imported = opts.imported !== false;
  const shared = opts.shared !== false;
  const minP = opts.minPages ?? 1;
  const maxP = opts.maxPages ?? 1;
  const flags = shared ? 0x03 : 0x01;

  const typeEntries: number[] = [];
  for (const f of opts.funcs) {
    typeEntries.push(0x60, ...uleb(f.params.length), ...f.params, ...uleb(f.results.length), ...f.results);
  }
  const funcIndices = opts.funcs.map((_, i) => i);
  const exports: number[] = [];
  for (let i = 0; i < opts.funcs.length; i++) {
    exports.push(...str(opts.funcs[i]!.name), 0x00, ...uleb(i));
  }
  const bodies: number[] = [];
  for (const f of opts.funcs) {
    const locals = f.locals ?? [];
    const bodyBytes: number[] = [...uleb(locals.length)];
    for (const [count, vt] of locals) {
      bodyBytes.push(...uleb(count), vt);
    }
    bodyBytes.push(...f.body, 0x0b);
    bodies.push(...uleb(bodyBytes.length), ...bodyBytes);
  }

  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...sec(1, [...uleb(opts.funcs.length), ...typeEntries]));
  if (imported) {
    out.push(...sec(2, [1, ...str("env"), ...str("memory"), 0x02, flags, ...uleb(minP), ...uleb(maxP)]));
  }
  out.push(...sec(3, [...uleb(funcIndices.length), ...funcIndices]));
  if (!imported) {
    out.push(...sec(5, [1, flags, ...uleb(minP), ...uleb(maxP)]));
  }
  out.push(...sec(7, [...uleb(opts.funcs.length), ...exports]));
  out.push(...sec(10, [...uleb(opts.funcs.length), ...bodies]));
  return new Uint8Array(out);
}

/**
 * Deterministic work-partitioned worker(tid: i32, threads: i32) -> ():
 *   for (i = tid; i < 16; i += threads) mem[i] = i + 1
 * Produces identical bytes [1..16] at offsets 0..15 for every thread count >= 1.
 */
function makeDeterministicPartitionMod(): Uint8Array {
  return makeSharedMod({
    funcs: [
      {
        name: "worker",
        params: [I32, I32],
        results: [],
        locals: [[1, I32]], // local 2 = i
        body: [
          0x20, 0, // local.get tid
          0x21, 2, // local.set i
          0x02, 0x40, // block
          0x03, 0x40, // loop
          0x20, 2, 0x41, ...sleb(16), 0x4f, // i >=u 16
          0x0d, 1, // br_if 1 (break)
          0x20, 2, // addr = i
          0x20, 2, 0x41, 1, 0x6a, // val = i + 1
          0x3a, 0x00, 0x00, // i32.store8 [i] = i + 1
          0x20, 2, 0x20, 1, 0x6a, // i + threads
          0x21, 2, // local.set i
          0x0c, 0, // br 0 (loop)
          0x0b, // end loop
          0x0b, // end block
        ],
      },
    ],
  });
}

/**
 * Count-dependent worker(tid: i32, threads: i32) -> ():
 *   if tid == 0: store 0xaaaaaaaa at [0]
 *   atomic.rmw.add i32 at [4], 1  (final u32 at [4] equals thread count!)
 */
function makeCountDependentMod(): Uint8Array {
  return makeSharedMod({
    funcs: [
      {
        name: "worker",
        params: [I32, I32],
        results: [],
        body: [
          0x20, 0, 0x45, // local.get tid; i32.eqz
          0x04, 0x40, // if
          0x41, 0, 0x41, ...sleb(0xaaaaaaaa | 0), 0x36, 0x02, 0x00, // i32.store [0] = 0xaaaaaaaa
          0x0b, // end if
          0x41, 4, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add [4], 1
          0x1a, // drop
        ],
      },
    ],
  });
}

/**
 * Matches at 1 and 2 threads, differs at 3+ threads at offset 8:
 *   if tid == 0 && threads >= 3: store8 0x7f at [8]
 */
function makeDifferAtThreeMod(): Uint8Array {
  return makeSharedMod({
    funcs: [
      {
        name: "worker",
        params: [I32, I32],
        results: [],
        body: [
          0x20, 0, 0x45, // tid == 0
          0x04, 0x40,
          0x20, 1, 0x41, 3, 0x4f, // threads >=u 3
          0x04, 0x40,
          0x41, 8, 0x41, ...sleb(0x7f), 0x3a, 0x00, 0x00, // i32.store8 [8] = 0x7f
          0x0b,
          0x0b,
        ],
      },
    ],
  });
}

/**
 * Traps when tid == 1.
 */
function makeTrappingWorkerMod(): Uint8Array {
  return makeSharedMod({
    funcs: [
      {
        name: "worker",
        params: [I32, I32],
        results: [],
        body: [
          0x20, 0, 0x41, 1, 0x46, // tid == 1
          0x04, 0x40,
          0x00, // unreachable
          0x0b,
        ],
      },
    ],
  });
}

test("parseThreadCountsList validates thread count lists", () => {
  assert.deepEqual(parseThreadCountsList("1,2,3,4"), { ok: true, counts: [1, 2, 3, 4] });
  assert.deepEqual(parseThreadCountsList(" 1 , 4 , 8 "), { ok: true, counts: [1, 4, 8] });
  assert.equal(parseThreadCountsList("").ok, false);
  assert.equal(parseThreadCountsList("0,1").ok, false);
  assert.equal(parseThreadCountsList("1,,2").ok, false);
  assert.equal(parseThreadCountsList("1,65").ok, false);
  assert.equal(parseThreadCountsList("1,abc").ok, false);
});

test("zero test --threads passes when output bytes match across 1,2,3,4 threads", () => {
  const mod = makeDeterministicPartitionMod();
  const dir = mkdtempSync(join(tmpdir(), "zerolang-test-threads-ok-"));
  try {
    const wasmPath = join(dir, "part.wasm");
    writeFileSync(wasmPath, mod);

    const res = runCli([
      "test", "--wasm", wasmPath, "--threads", "1,2,3,4", "--mem-dump", "0:16", "--json",
    ]);
    assert.equal(res.status, 0, `expected exit 0: ${res.stdout} ${res.stderr}`);
    const rep = JSON.parse(res.stdout) as {
      ok: boolean;
      code: string;
      mode: string;
      checks_race_freedom: boolean;
      threads: number[];
      baseline_threads: number;
      output_bytes: number;
      runs: { threads: number; output_sha256: string }[];
      message: string;
    };
    assert.equal(rep.ok, true);
    assert.equal(rep.code, "verified");
    assert.equal(rep.mode, "threads");
    assert.equal(rep.checks_race_freedom, false);
    assert.deepEqual(rep.threads, [1, 2, 3, 4]);
    assert.equal(rep.baseline_threads, 1);
    assert.equal(rep.output_bytes, 16);
    assert.equal(rep.runs.length, 4);
    for (const r of rep.runs) {
      assert.equal(r.output_sha256, rep.runs[0]!.output_sha256);
    }
    assert.ok(rep.message.includes("not race freedom"));

    // Also verify explicit --arg i32:tid --arg i32:threads, --mem-write, random schedule, and --hex input
    const hexRes = runCli([
      "test",
      "--hex", Buffer.from(mod).toString("hex"),
      "--threads", "1,2,4",
      "--invoke", "worker",
      "--arg", "i32:tid",
      "--arg", "i32:threads",
      "--mem-write", "16:deadbeef",
      "--mem-dump", "0:20",
      "--schedule", "random",
      "--schedule-seed", "42",
      "--detect-races",
    ]);
    assert.equal(hexRes.status, 0, `expected exit 0: ${hexRes.stdout} ${hexRes.stderr}`);
    const hexRep = JSON.parse(hexRes.stdout) as { ok: boolean; output_bytes: number; runs: { race_lint?: { status: string } }[] };
    assert.equal(hexRep.ok, true);
    assert.equal(hexRep.output_bytes, 20);
    assert.equal(hexRep.runs[0]?.race_lint?.status, "clean");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero test --threads fails and reports first differing thread count and byte offset", () => {
  const countDep = makeCountDependentMod();
  const dir = mkdtempSync(join(tmpdir(), "zerolang-test-threads-diff-"));
  try {
    const depPath = join(dir, "dep.wasm");
    writeFileSync(depPath, countDep);

    // Full-slice dump starting at 0: differs at count 2, offset 4
    const res = runCli([
      "test", "--wasm", depPath, "--threads", "1,2,3,4", "--mem-dump", "0:8", "--json",
    ]);
    assert.equal(res.status, 1, `expected exit 1: ${res.stdout}`);
    const rep = JSON.parse(res.stdout) as {
      ok: boolean;
      code: string;
      checks_race_freedom: boolean;
      baseline_threads: number;
      differing_threads: number;
      differing_offset: number;
      memory_offset: number;
      expected_byte: number;
      actual_byte: number;
      runs: unknown[];
    };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "threads-output-mismatch");
    assert.equal(rep.checks_race_freedom, false);
    assert.equal(rep.baseline_threads, 1);
    assert.equal(rep.differing_threads, 2);
    assert.equal(rep.differing_offset, 4);
    assert.equal(rep.memory_offset, 4);
    assert.equal(rep.expected_byte, 1);
    assert.equal(rep.actual_byte, 2);
    assert.equal(rep.runs.length, 2);

    // Dump slice starting at offset 4: relative offset is 0, memory_offset is 4
    const sliceRes = runCli([
      "test", "--wasm", depPath, "--threads", "1,2,3,4", "--mem-dump", "4:4", "--json",
    ]);
    assert.equal(sliceRes.status, 1);
    const sliceRep = JSON.parse(sliceRes.stdout) as {
      differing_threads: number;
      differing_offset: number;
      memory_offset: number;
    };
    assert.equal(sliceRep.differing_threads, 2);
    assert.equal(sliceRep.differing_offset, 0);
    assert.equal(sliceRep.memory_offset, 4);

    // Full shared memory comparison (no --mem-dump): also reports offset 4
    const fullRes = runCli(["test", "--wasm", depPath, "--threads", "1,2", "--json"]);
    assert.equal(fullRes.status, 1);
    const fullRep = JSON.parse(fullRes.stdout) as {
      differing_threads: number;
      differing_offset: number;
      baseline_bytes: number;
    };
    assert.equal(fullRep.differing_threads, 2);
    assert.equal(fullRep.differing_offset, 4);
    assert.equal(fullRep.baseline_bytes, 65536);

    // Module matching at 1 and 2, differing only at 3 at offset 8
    const diff3Path = join(dir, "diff3.wasm");
    writeFileSync(diff3Path, makeDifferAtThreeMod());
    const res3 = runCli([
      "test", "--wasm", diff3Path, "--threads", "1,2,3,4", "--mem-dump", "0:16", "--json",
    ]);
    assert.equal(res3.status, 1);
    const rep3 = JSON.parse(res3.stdout) as {
      ok: boolean;
      code: string;
      differing_threads: number;
      differing_offset: number;
      expected_byte: number;
      actual_byte: number;
      runs: unknown[];
    };
    assert.equal(rep3.ok, false);
    assert.equal(rep3.code, "threads-output-mismatch");
    assert.equal(rep3.differing_threads, 3);
    assert.equal(rep3.differing_offset, 8);
    assert.equal(rep3.expected_byte, 0);
    assert.equal(rep3.actual_byte, 0x7f);
    assert.equal(rep3.runs.length, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero test --threads fails closed on unshared memory, traps, OOB dump, and usage errors", () => {
  // Unshared memory -> shared-import-required
  const unshared = makeSharedMod({
    imported: false,
    shared: false,
    funcs: [{ name: "worker", params: [], results: [], body: [] }],
  });
  const unsharedRep = runWasmThreadsDeterminismTest(unshared, { threadCounts: [1, 2] });
  assert.equal(unsharedRep.ok, false);
  assert.equal(unsharedRep.code, "shared-import-required");

  // Worker trap at count 2 -> threads-run-failed
  const trapMod = makeTrappingWorkerMod();
  const trapRep = runWasmThreadsDeterminismTest(trapMod, { threadCounts: [1, 2] });
  assert.equal(trapRep.ok, false);
  assert.equal(trapRep.code, "threads-run-failed");
  if (!trapRep.ok && trapRep.code === "threads-run-failed") {
    assert.equal(trapRep.failed_threads, 2);
  }

  // OOB --mem-dump
  const partMod = makeDeterministicPartitionMod();
  const oobRep = runWasmThreadsDeterminismTest(partMod, {
    threadCounts: [1, 2],
    memDump: { offset: 65536, len: 4 },
  });
  assert.equal(oobRep.ok, false);
  assert.equal(oobRep.code, "memory-out-of-bounds");

  // CLI usage errors exit 2
  assert.equal(runCli(["test", "--threads", "1,2"]).status, 2);
  assert.equal(runCli(["test", "--wasm", "/tmp/nonexistent.wasm"]).status, 2);
  assert.equal(runCli(["test", "--wasm", "/tmp/nonexistent.wasm", "--threads", "0,2"]).status, 2);
  assert.equal(runCli(["test", "--wasm", "/tmp/nonexistent.wasm", "--threads", "1,,2"]).status, 2);
  assert.equal(runCli(["test", "--wasm", "/tmp/nonexistent.wasm", "--threads", "1,2", "--project", "/tmp"]).status, 2);

  // Valueless --arg and --mem-write must be rejected with exit 2, never silently discarded
  const partHex = Buffer.from(partMod).toString("hex");
  assert.equal(runCli(["test", "--hex", partHex, "--threads", "1,2", "--arg"]).status, 2);
  assert.equal(runCli(["test", "--hex", partHex, "--threads", "1,2", "--arg", "--mem-dump", "0:16"]).status, 2);
  assert.equal(runCli(["test", "--hex", partHex, "--threads", "1,2", "--arg="]).status, 2);
  assert.equal(runCli(["test", "--hex", partHex, "--threads", "1,2", "--mem-write"]).status, 2);
  assert.equal(runCli(["test", "--hex", partHex, "--threads", "1,2", "--mem-write", "--mem-dump", "0:16"]).status, 2);
  assert.equal(runCli(["test", "--hex", partHex, "--threads", "1,2", "--mem-write="]).status, 2);
});
