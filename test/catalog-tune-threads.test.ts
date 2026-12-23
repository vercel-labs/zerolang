import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT, runCli } from "./harness.ts";

const BUNDLE_DIR = join(ROOT, "catalog/wasm/tune_threads@0.0.0");
const HEX_PATH = join(BUNDLE_DIR, "src/wasm32/tune_threads.hex");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function loadTuneThreadsBytes(): Uint8Array {
  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

function writeU32Le(mem: Uint8Array, off: number, val: number): void {
  const v = val >>> 0;
  mem[off] = v & 0xff;
  mem[off + 1] = (v >>> 8) & 0xff;
  mem[off + 2] = (v >>> 16) & 0xff;
  mem[off + 3] = (v >>> 24) & 0xff;
}

function readU32Le(mem: Uint8Array, off: number): number {
  return (
    ((mem[off] as number) |
      ((mem[off + 1] as number) << 8) |
      ((mem[off + 2] as number) << 16) |
      ((mem[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64Le(mem: Uint8Array, off: number): { lo: number; hi: number } {
  return {
    lo: readU32Le(mem, off),
    hi: readU32Le(mem, off + 4),
  };
}

test("wasm/tune_threads@0.0.0 validates, verifies statically, passes fmt/lint, and fails closed on tamper", () => {
  const val = runCli(["catalog", "validate", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(val.status, 0, val.stdout + val.stderr);
  const valRep = JSON.parse(val.stdout) as { ok: boolean; code: string; kind: string; codeBytes: number };
  assert.equal(valRep.ok, true);
  assert.equal(valRep.code, "valid");
  assert.equal(valRep.kind, "routine");
  assert.equal(valRep.codeBytes, 258);

  const ver = runCli(["catalog", "verify", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(ver.status, 0, ver.stdout + ver.stderr);
  const verRep = JSON.parse(ver.stdout) as { ok: boolean; code: string; facts: { loops: number } };
  assert.equal(verRep.ok, true);
  assert.equal(verRep.code, "verified");
  assert.equal(verRep.facts.loops, 0);

  const fmt = runCli(["fmt", "--target", "wasm32-browser", "--file", HEX_PATH, "--check"]);
  assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

  const lint = runCli(["lint", "--target", "wasm32-browser", "--file", HEX_PATH]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);

  // Tamper check fails closed
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-tt-tamper-"));
  const copy = join(tmp, "tune_threads@0.0.0");
  try {
    cpSync(BUNDLE_DIR, copy, { recursive: true });
    const h = join(copy, "src/wasm32/tune_threads.hex");
    writeFileSync(h, readFileSync(h, "utf8") + "; tampered\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("wasm/tune_threads@0.0.0 tries thread counts at runtime, keeps the fastest, and guards invalid inputs", () => {
  const dec = decodeWasmModule(loadTuneThreadsBytes());
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const pub = JSON.parse(readFileSync(join(BUNDLE_DIR, "tests/public.json"), "utf8")) as {
    cases: {
      name: string;
      candidates: number[];
      timings_ns: number[];
      expected_returns: number[];
      expected_best: number;
      expected_best_ns: number;
      steady_state_return: number;
    }[];
  };

  for (const tc of pub.cases) {
    const instRes = instantiateModule(dec.module);
    assert.equal(instRes.ok, true, tc.name);
    if (!instRes.ok) continue;
    const inst = instRes.instance;
    const mem = inst.memories[0]!.bytes;

    const base = 64; // 8-byte aligned state_ptr
    writeU32Le(mem, base + 0, tc.candidates.length);
    writeU32Le(mem, base + 4, 0); // index = 0
    writeU32Le(mem, base + 8, 0); // best_threads = 0
    writeU32Le(mem, base + 12, 0); // done = 0
    writeU32Le(mem, base + 16, 0xffffffff);
    writeU32Le(mem, base + 20, 0xffffffff);
    for (let i = 0; i < tc.candidates.length; i++) {
      writeU32Le(mem, base + 24 + i * 4, tc.candidates[i] as number);
    }

    for (let i = 0; i < tc.timings_ns.length; i++) {
      const ns = tc.timings_ns[i] as number;
      const callRes = callExport(inst, "tune_threads_step", [i32Val(base), i64Val(ns >>> 0, Math.floor(ns / 0x100000000) >>> 0)]);
      assert.equal(callRes.status, "returned", `${tc.name} step ${i}`);
      if (callRes.status === "returned") {
        assert.equal(callRes.values[0]?.a, tc.expected_returns[i], `${tc.name} step ${i} return`);
      }
      const expectedDone = i + 1 >= tc.candidates.length ? 1 : 0;
      assert.equal(readU32Le(mem, base + 12), expectedDone, `${tc.name} step ${i} done`);
    }

    assert.equal(readU32Le(mem, base + 8), tc.expected_best, `${tc.name} best_threads`);
    assert.equal(readU64Le(mem, base + 16).lo, tc.expected_best_ns >>> 0, `${tc.name} best_ns`);

    // Steady-state call after done == 1 keeps best_threads even if a smaller timing is passed
    const steady = callExport(inst, "tune_threads_step", [i32Val(base), i64Val(1, 0)]);
    assert.equal(steady.status, "returned");
    if (steady.status === "returned") {
      assert.equal(steady.values[0]?.a, tc.steady_state_return, `${tc.name} steady state`);
    }
    assert.equal(readU32Le(mem, base + 8), tc.expected_best);
    assert.equal(readU64Le(mem, base + 16).lo, tc.expected_best_ns >>> 0);
  }

  // 64-bit unsigned timing comparison (> 2^32 ns) and invalid header/pointer guards
  const instRes = instantiateModule(dec.module);
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const inst = instRes.instance;
  const mem = inst.memories[0]!.bytes;

  // Misaligned pointer (4) and OOB pointer (65264) return 0 without trapping
  const mis = callExport(inst, "tune_threads_step", [i32Val(4), i64Val(100, 0)]);
  assert.equal(mis.status, "returned");
  if (mis.status === "returned") assert.equal(mis.values[0]?.a, 0);

  const oob = callExport(inst, "tune_threads_step", [i32Val(65264), i64Val(100, 0)]);
  assert.equal(oob.status, "returned");
  if (oob.status === "returned") assert.equal(oob.values[0]?.a, 0);

  // count = 0 and count = 65 return 0 without trapping
  writeU32Le(mem, 0, 0);
  const c0 = callExport(inst, "tune_threads_step", [i32Val(0), i64Val(100, 0)]);
  assert.equal(c0.status, "returned");
  if (c0.status === "returned") assert.equal(c0.values[0]?.a, 0);

  writeU32Le(mem, 0, 65);
  const c65 = callExport(inst, "tune_threads_step", [i32Val(0), i64Val(100, 0)]);
  assert.equal(c65.status, "returned");
  if (c65.status === "returned") assert.equal(c65.values[0]?.a, 0);

  // 64-bit timings: candidate 2 takes 0x00000001_00000010 ns, candidate 4 takes 0x00000000_ffffffff ns -> 4 wins
  writeU32Le(mem, 128, 2);
  writeU32Le(mem, 132, 0);
  writeU32Le(mem, 152, 2);
  writeU32Le(mem, 156, 4);
  const s0 = callExport(inst, "tune_threads_step", [i32Val(128), i64Val(0x10, 1)]);
  assert.equal(s0.status, "returned");
  if (s0.status === "returned") assert.equal(s0.values[0]?.a, 4);
  const s1 = callExport(inst, "tune_threads_step", [i32Val(128), i64Val(0xffffffff, 0)]);
  assert.equal(s1.status, "returned");
  if (s1.status === "returned") assert.equal(s1.values[0]?.a, 4);
});

test("wasm/tune_threads@0.0.0 discharges full functional Z3 proof", { skip: !HAS_Z3 }, () => {
  const bytes = loadTuneThreadsBytes();
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-tt-z3-"));
  try {
    const wasmPath = join(tmp, "tt.wasm");
    writeFileSync(wasmPath, bytes);
    const res = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "tune_threads_step",
      "--spec", join(BUNDLE_DIR, "spec.json"),
      "--hints", join(BUNDLE_DIR, "proof/wasm32/proof.json"),
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rep = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: unknown[] };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
    assert.ok(rep.vcs.length >= 10);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
