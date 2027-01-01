import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const ROUTINES = [
  "task_table_init",
  "task_spawn",
  "task_table_poll",
  "task_complete",
  "cancel_tree_mark",
  "cancel_tree_is_cancelled",
  "waker_bitset_set",
  "waker_bitset_pop",
  "timer_wheel_step",
  "reactor_step",
  "work_steal_push",
  "work_steal_idx",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const cmd = zeroBin ? zeroBin : process.execPath;
  const cmdArgs = zeroBin ? args : [join(ROOT, "src/cli.ts"), ...args];
  const res = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

function instantiateWasm(routine: (typeof ROUTINES)[number]): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, "catalog", "async", `${routine}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `failed to parse wasm32 hex for ${routine}`);
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(new Uint8Array(parsed.bytes)));
}

describe("catalog/async stdlib area (Area 26: sans-I/O step-reactor, timers, cancel tree, wakers, work-stealing)", () => {
  it("validates, verifies, and executes all public cases across x86_64, arm64, and wasm32", () => {
    for (const routine of ROUTINES) {
      const base = join("catalog", "async", `${routine}@0.0.0`);
      const val = runCli(["catalog", "validate", "--dir", base, "--json"]);
      assert.equal(val.status, 0, `catalog validate failed for ${routine}: ${val.stdout}${val.stderr}`);
      const valJson = JSON.parse(val.stdout) as { ok: boolean };
      assert.equal(valJson.ok, true);

      for (const arch of ARCHES) {
        const ver = runCli(["catalog", "verify", "--dir", join(base, arch), "--json"]);
        assert.equal(ver.status, 0, `catalog verify failed for ${routine}/${arch}: ${ver.stdout}${ver.stderr}`);
        const verJson = JSON.parse(ver.stdout) as {
          ok: boolean;
          cases?: { executed: number; skipped: number; failed: number };
        };
        assert.equal(verJson.ok, true, `catalog verify returned ok=false for ${routine}/${arch}`);
        assert.equal(verJson.cases?.failed ?? 0, 0, `failed cases for ${routine}/${arch}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.ok((verJson.cases?.executed ?? 0) > 0, `expected executed cases for ${routine}/${arch}`);
          assert.equal(verJson.cases?.skipped ?? 0, 0, `expected zero skipped cases for ${routine}/${arch}`);
        }
      }
    }
  });

  it("runs a deterministic virtual-clock async runtime simulation composing all 12 wasm32 routines", () => {
    // 1. Task table lifecycle: init -> spawn -> poll -> complete
    const initInst = instantiateWasm("task_table_init");
    const spawnInst = instantiateWasm("task_spawn");
    const pollInst = instantiateWasm("task_table_poll");
    const compInst = instantiateWasm("task_complete");

    const initMem = new Uint8Array((initInst.exports.memory as WasmMemoryLike).buffer);
    initMem.fill(0xaa, 0, 16);
    assert.equal((initInst.exports.task_table_init as (s: number, n: number) => number)(0, 8), 8);
    assert.deepEqual(Array.from(initMem.slice(0, 8)), [0, 0, 0, 0, 0, 0, 0, 0]);
    assert.equal(initMem[8], 0xaa);

    const spawnMem = new Uint8Array((spawnInst.exports.memory as WasmMemoryLike).buffer);
    spawnMem.set(initMem.slice(0, 8), 0);
    const spawnFn = spawnInst.exports.task_spawn as (s: number, n: number) => number;
    for (let t = 0; t < 5; t++) assert.equal(spawnFn(0, 8), t);
    assert.deepEqual(Array.from(spawnMem.slice(0, 8)), [1, 1, 1, 1, 1, 0, 0, 0]);

    const pollMem = new Uint8Array((pollInst.exports.memory as WasmMemoryLike).buffer);
    pollMem.set(spawnMem.slice(0, 8), 0);
    const pollFn = pollInst.exports.task_table_poll as (s: number, n: number, start: number) => number;
    assert.equal(pollFn(0, 8, 2), 2);
    assert.equal(pollFn(0, 8, 3), 3);
    assert.equal(pollFn(0, 8, 5), 0); // wraps around!
    assert.equal(pollMem[0], 2);
    assert.equal(pollMem[2], 2);
    assert.equal(pollMem[3], 2);

    const compMem = new Uint8Array((compInst.exports.memory as WasmMemoryLike).buffer);
    compMem.set(pollMem.slice(0, 8), 0);
    const compFn = compInst.exports.task_complete as (s: number, n: number, i: number, ns: number) => number;
    assert.equal(compFn(0, 8, 2, 3), 1); // RUNNING -> WAITING
    assert.equal(compFn(0, 8, 3, 3), 1); // RUNNING -> WAITING
    assert.equal(compFn(0, 8, 0, 4), 1); // RUNNING -> DONE
    assert.equal(compFn(0, 8, 1, 4), 0); // READY (not RUNNING) rejected!

    // 2. Timer wheel expiration (bit 7 = TIMER_ARMED)
    const twInst = instantiateWasm("timer_wheel_step");
    const twBuf = (twInst.exports.memory as WasmMemoryLike).buffer;
    const twU8 = new Uint8Array(twBuf);
    const twU64 = new BigUint64Array(twBuf);
    twU8.set(compMem.slice(0, 8), 4096);
    twU8[4096 + 2] = 0x83; // task 2: WAITING + TIMER_ARMED (deadline 500)
    twU8[4096 + 3] = 0x83; // task 3: WAITING + TIMER_ARMED (deadline 2500)
    twU64[0 + 2] = 500n;
    twU64[0 + 3] = 2500n;
    const twFn = twInst.exports.timer_wheel_step as (dl: number, st: number, n: number, now: bigint) => number;
    assert.equal(twFn(0, 4096, 8, 1000n), 1);
    assert.equal(twU8[4096 + 2], 1); // woken to READY!
    assert.equal(twU8[4096 + 3], 0x83); // still armed!

    // 3. Reactor I/O readiness wake (including timed-wait 0x83 = WAITING | TIMER_ARMED)
    const rxInst = instantiateWasm("reactor_step");
    const rxBuf = (rxInst.exports.memory as WasmMemoryLike).buffer;
    const rxU8 = new Uint8Array(rxBuf);
    const rxU32 = new Uint32Array(rxBuf);
    rxU8.set(twU8.slice(4096, 4096 + 8), 4096);
    assert.equal(rxU8[4096 + 3], 0x83); // task 3 waiting on fd with TIMER_ARMED
    rxU32[0] = 1; // POLLIN
    rxU32[1] = 0; // no event
    rxU32[256 + 0] = 3; // fd 0 -> task 3 (0x83 -> wakes & disarms timer!)
    rxU32[256 + 1] = 2; // fd 1 -> task 2
    const rxFn = rxInst.exports.reactor_step as (ev: number, tk: number, st: number, nev: number, nt: number) => number;
    assert.equal(rxFn(0, 1024, 4096, 2, 8), 1);
    assert.equal(rxU8[4096 + 3], 1); // task 3 woken to READY (and TIMER_ARMED cleared)!

    // 4. Waker bitset set + pop across multiple 64-bit words
    const wbsInst = instantiateWasm("waker_bitset_set");
    const wbpInst = instantiateWasm("waker_bitset_pop");
    const wbsU8 = new Uint8Array((wbsInst.exports.memory as WasmMemoryLike).buffer);
    const wbpU8 = new Uint8Array((wbpInst.exports.memory as WasmMemoryLike).buffer);
    const wbsFn = wbsInst.exports.waker_bitset_set as (b: number, nw: number, tid: number) => number;
    const wbpFn = wbpInst.exports.waker_bitset_pop as (b: number, nw: number) => number;
    assert.equal(wbsFn(0, 4, 69), 1);
    assert.equal(wbsFn(0, 4, 3), 1);
    assert.equal(wbsFn(0, 4, 3), 0); // already set
    wbpU8.set(wbsU8.slice(0, 32), 0);
    assert.equal(wbpFn(0, 4), 3);
    assert.equal(wbpFn(0, 4), 69);
    assert.equal(wbpFn(0, 4) >>> 0, 0xffffffff);

    // 5. Chase-Lev work-stealing deque push + owner LIFO pop + thief FIFO steal
    const wspInst = instantiateWasm("work_steal_push");
    const wsiInst = instantiateWasm("work_steal_idx");
    const wspBuf = (wspInst.exports.memory as WasmMemoryLike).buffer;
    const wsiBuf = (wsiInst.exports.memory as WasmMemoryLike).buffer;
    const wspFn = wspInst.exports.work_steal_push as (r: number, h: number, m: number, tid: number) => number;
    const wsiFn = wsiInst.exports.work_steal_idx as (r: number, h: number, m: number, steal: number) => number;
    assert.equal(wspFn(0, 4096, 3, 10), 1);
    assert.equal(wspFn(0, 4096, 3, 20), 1);
    assert.equal(wspFn(0, 4096, 3, 30), 1);
    assert.equal(wspFn(0, 4096, 3, 40), 1);
    assert.equal(wspFn(0, 4096, 3, 50), 0); // full (cap = 4)
    new Uint8Array(wsiBuf).set(new Uint8Array(wspBuf).slice(0, 4112), 0);
    assert.equal(wsiFn(0, 4096, 3, 1), 10); // thief steals oldest FIFO
    assert.equal(wsiFn(0, 4096, 3, 0), 40); // owner pops newest LIFO
    assert.equal(wsiFn(0, 4096, 3, 1), 20);
    assert.equal(wsiFn(0, 4096, 3, 0), 30);
    assert.equal(wsiFn(0, 4096, 3, 1) >>> 0, 0xffffffff); // empty

    // 6. Structured cancellation tree propagation + cycle-safe ancestor query
    const cmInst = instantiateWasm("cancel_tree_mark");
    const ciInst = instantiateWasm("cancel_tree_is_cancelled");
    const cmBuf = (cmInst.exports.memory as WasmMemoryLike).buffer;
    const cmU32 = new Uint32Array(cmBuf);
    const cmU8 = new Uint8Array(cmBuf);
    // Tree: 0(root) -> 1 -> 2, 0 -> 3; independent root 4
    cmU32.set([0xffffffff, 0, 1, 0, 0xffffffff], 0);
    cmU8.set([0, 0, 0, 0, 0], 1024);
    const cmFn = cmInst.exports.cancel_tree_mark as (p: number, f: number, n: number, r: number) => number;
    assert.equal(cmFn(0, 1024, 5, 0), 4);
    assert.deepEqual(Array.from(cmU8.slice(1024, 1029)), [1, 1, 1, 1, 0]);

    const ciBuf = (ciInst.exports.memory as WasmMemoryLike).buffer;
    new Uint8Array(ciBuf).set(cmU8.slice(0, 1029), 0);
    const ciFn = ciInst.exports.cancel_tree_is_cancelled as (p: number, f: number, n: number, idx: number) => number;
    assert.equal(ciFn(0, 1024, 5, 2), 1);
    assert.equal(ciFn(0, 1024, 5, 4), 0);
    // Cycle-safety check: 0 <-> 1 both uncancelled terminates with 0
    new Uint32Array(ciBuf).set([1, 0], 0);
    new Uint8Array(ciBuf).set([0, 0], 1024);
    assert.equal(ciFn(0, 1024, 2, 0), 0);
  });

  it("qualifies all 12 catalog/async routines with full-tier x86_64, arm64, and wasm32 coverage", () => {
    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true);
    assert.equal(qual.unqualified, 0);
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const routine of ROUTINES) {
      assert.equal(qualIds.has(`async/${routine}`), true, `async/${routine} not qualified`);
      assert.equal(qualIds.has(`async-arm64/${routine}`), true, `async-arm64/${routine} not qualified`);
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "async-tamper-"));
    try {
      const dst = join(tmp, "task_complete@0.0.0");
      cpSync(join(ROOT, "catalog/async/task_complete@0.0.0"), dst, { recursive: true });
      const hexPath = join(dst, "x86_64/code.hex");
      const orig = readFileSync(hexPath, "utf8");
      writeFileSync(hexPath, orig.replace("b8 01 00 00 00", "b8 02 00 00 00"));
      const val = runCli(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(val.status, 0, "tampered bundle must fail catalog validate");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 36 catalog/async bundles live with Z3 when available", () => {
    const probe = spawnSync("z3", ["--version"], { encoding: "utf8" });
    if (probe.status !== 0) return;
    const tmp = mkdtempSync(join(tmpdir(), "async-z3-"));
    try {
      for (const routine of ROUTINES) {
        const dir = join(ROOT, "catalog/async", `${routine}@0.0.0`);
        const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
          arches: Record<string, { contract: unknown }>;
        };
        for (const [arch, tgt] of [
          ["x86_64", "linux-x86_64"],
          ["arm64", "linux-aarch64"],
          ["wasm32", "wasm32"],
        ] as const) {
          const args = [
            "prove",
            "--target",
            tgt,
            "--hex",
            join(dir, arch, "code.hex"),
            "--spec",
            join(dir, arch, "spec.json"),
            "--rlimit",
            "100000000",
            "--timeout-ms",
            "60000",
            "--no-cache",
            "--json",
          ];
          if (arch !== "wasm32") {
            const cf = join(tmp, `${routine}-${arch}-contract.json`);
            writeFileSync(cf, JSON.stringify(manifest.arches[arch]!.contract));
            args.push("--contract", cf);
          } else {
            args.push("--func", routine);
          }
          const proofPath = join(dir, arch, "proof.json");
          if (existsSync(proofPath)) args.push("--hints", proofPath);
          const res = runCli(args);
          assert.equal(res.status, 0, `prove failed for ${routine}/${arch}: ${res.stdout}${res.stderr}`);
          const j = JSON.parse(res.stdout) as { verdict?: string };
          assert.equal(j.verdict, "PROVED", `expected PROVED for ${routine}/${arch}, got ${String(j.verdict)}`);
        }
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
