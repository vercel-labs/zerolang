/**
 * PR 2 tests for WebAssembly Threads & Atomics execution in the built-in stepping interpreter:
 *   1. Every single one of the 67 `0xfe` opcodes executes bit-exactly across `wasm32` and `wasm64`
 *      and matches V8 (and Wasmtime 51.0.1 when installed).
 *   2. Exact alignment -> bounds -> sharedness trap checking, including simultaneous-fault
 *      `trap-set` classification (`(ea % w !== 0) && (offset + w > maxPages * 65536)`).
 *   3. Bidirectional shared-memory import linking checks (`shared` <- `unshared` and
 *      `unshared` <- `shared` both fail closed).
 *   4. Deterministic wall-clock-independent single-thread `wait32`/`wait64` semantics:
 *      mismatch (`1`), `timeout == 0` (`2`), finite `timeout > 0` within/past `maxVirtualWaitNs`
 *      (including repeated `i64::MAX` overflow check), and `timeout < 0` (`blocked-wait`).
 *   5. Seeded shared-memory interference injector (`interference: { seed }`): deterministic replay,
 *      byte mutations, shared growth in `[min, max]`, and legal `wait`/`notify` outcome injection.
 *   6. `zero trace --wasm` executes and decodes `0xfe` mnemonics cleanly.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildLockstepCorpus } from "../scripts/wasm-lockstep/corpus.ts";
import { runV8Export } from "../scripts/wasm-lockstep/v8.ts";

function classifyTrap(detail: string): string {
  const d = detail.toLowerCase();
  if (d.includes("unaligned-atomic-access") || d.includes("unaligned atomic") || d.includes("unaligned accesses")) {
    return "unaligned-atomic";
  }
  if (
    d.includes("atomic-wait-on-unshared-memory") ||
    d.includes("atomic wait on non-shared memory") ||
    d.includes("atomics.wait cannot be called in this context")
  ) {
    return "wait-on-unshared";
  }
  if (d.includes("out-of-bounds-memory-access") || d.includes("memory access out of bounds") || d.includes("out of bounds memory")) {
    return "oob-memory";
  }
  return "non-trap-error";
}
import { T_I32, T_I64, buildWasm, feOp, i32Const, i64Const } from "../scripts/wasm-lockstep/wasm-builder.ts";
import {
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64ToDecimal,
  i64Val,
  instantiateModule,
  parseI64Text,
  prepareCall,
  run,
  I64_OUT,
  type ImportEntry,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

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

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function utf8(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

test("all threads/atomics lockstep corpus cases agree across Node interpreter, V8, and Wasmtime 51.0.1", () => {
  const allCases = buildLockstepCorpus().filter(
    (c) => c.id.startsWith("threads/") || c.id.startsWith("trap/threads-"),
  );
  assert.ok(allCases.length >= 18, `expected >= 18 threads lockstep cases, got ${String(allCases.length)}`);

  const hasWasmtime = spawnSync("wasmtime", ["--version"], { encoding: "utf8" }).status === 0;
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr2-"));
  try {
    for (const c of allCases) {
      const dec = decodeWasmModule(c.wasm);
      assert.equal(dec.ok, true, `${c.id}: decode failed: ${dec.ok ? "" : dec.error}`);
      if (!dec.ok) continue;
      const inst = instantiateModule(dec.module, {
        limits: { fuel: 5_000_000, timeoutMs: 10_000, maxMemoryBytes: 16 * 1024 * 1024, maxCallDepth: 256 },
        imports: null,
        hooks: null,
      });
      assert.equal(inst.ok, true, `${c.id}: instantiate failed`);
      if (!inst.ok) continue;

      const args: WasmValue[] = c.args.map((a) => {
        if (a.type === "i32") return i32Val(a.value);
        parseI64Text(a.value.toString(10));
        return i64Val(I64_OUT[0] as number, I64_OUT[1] as number);
      });
      const res = callExport(inst.instance, c.exportName, args);
      const v8 = runV8Export(c.wasm, c.exportName, c.args);

      let wt: { trapped: false; values: bigint[] } | { trapped: true; detail: string } | null = null;
      if (hasWasmtime) {
        const p = join(tmpDir, c.id.replace(/[^a-zA-Z0-9_-]/g, "_") + ".wasm");
        writeFileSync(p, c.wasm);
        const wArgs = ["run", "-W", "threads=y,shared-memory=y,memory64=y", "--invoke", c.exportName, "--", p];
        for (const a of c.args) {
          wArgs.push(a.type === "i64" ? BigInt.asIntN(64, a.value).toString(10) : String(a.value | 0));
        }
        const proc = spawnSync("wasmtime", wArgs, { encoding: "utf8", timeout: 15_000 });
        if (proc.status !== 0) {
          wt = { trapped: true, detail: (proc.stderr ?? "").trim() };
        } else {
          const lines = (proc.stdout ?? "").split("\n").map((s) => s.trim()).filter((s) => s.length > 0);
          wt = { trapped: false, values: lines.map((s) => BigInt(s)) };
        }
      }

      if (c.expectTrap) {
        assert.equal(res.status, "trapped", `${c.id}: interpreter must trap`);
        assert.equal(v8.trapped, true, `${c.id}: V8 must trap`);
        const nc = classifyTrap(res.status === "trapped" ? res.trap : "");
        const vc = classifyTrap(v8.trapped ? v8.detail : "");
        assert.notEqual(nc, "non-trap-error", `${c.id}: interpreter trap misclassified`);
        assert.notEqual(vc, "non-trap-error", `${c.id}: V8 trap misclassified`);
        if (c.expectTrapSet !== undefined) {
          assert.ok(c.expectTrapSet.includes(nc as never), `${c.id}: interp class ${nc} not in set`);
          assert.ok(c.expectTrapSet.includes(vc as never), `${c.id}: V8 class ${vc} not in set`);
          if (wt !== null) {
            assert.equal(wt.trapped, true, `${c.id}: Wasmtime must trap`);
            const wc = classifyTrap(wt.trapped ? wt.detail : "");
            assert.ok(c.expectTrapSet.includes(wc as never), `${c.id}: Wasmtime class ${wc} not in set`);
          }
        } else {
          assert.equal(nc, vc, `${c.id}: interp(${nc}) != V8(${vc})`);
          if (wt !== null) {
            assert.equal(wt.trapped, true, `${c.id}: Wasmtime must trap`);
            assert.equal(nc, classifyTrap(wt.trapped ? wt.detail : ""), `${c.id}: interp != Wasmtime`);
          }
        }
      } else {
        assert.equal(res.status, "returned", `${c.id}: interpreter returned ${res.status}`);
        assert.equal(v8.trapped, false, `${c.id}: V8 unexpectedly trapped: ${v8.trapped ? v8.detail : ""}`);
        if (res.status === "returned" && !v8.trapped) {
          const got = res.values.map((v) =>
            v.tag === VAL_I32 ? BigInt(v.a | 0) : BigInt(i64ToDecimal(v.a, v.b)),
          );
          assert.deepEqual(got, v8.values, `${c.id}: interpreter vs V8 mismatch`);
          if (wt !== null) {
            assert.equal(wt.trapped, false, `${c.id}: Wasmtime trapped: ${wt.trapped ? wt.detail : ""}`);
            if (!wt.trapped) assert.deepEqual(got, wt.values, `${c.id}: interpreter vs Wasmtime mismatch`);
          }
        }
      }
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("bidirectional shared-memory import linking rejects shared/unshared mismatches", () => {
  const hdr = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  const makeImpMod = (flags: number): Uint8Array =>
    new Uint8Array([
      ...hdr,
      ...sec(1, [1, 0x60, 0, 1, T_I32]),
      ...sec(2, [1, ...utf8("env"), ...utf8("memory"), 0x02, flags, 1, 2]),
      ...sec(3, [1, 0]),
      ...sec(7, [1, ...utf8("f"), 0x00, 0]),
      ...sec(10, [1, 4, 0, 0x3f, 0x00, 0x0b]),
    ]);

  const sharedMod = decodeWasmModule(makeImpMod(0x03));
  const unsharedMod = decodeWasmModule(makeImpMod(0x01));
  assert.equal(sharedMod.ok, true);
  assert.equal(unsharedMod.ok, true);
  if (!sharedMod.ok || !unsharedMod.ok) return;

  const mkImp = (isShared: boolean): ImportEntry[] => [
    {
      module: "env",
      name: "memory",
      kind: "memory",
      func: null,
      global: null,
      table: null,
      memory: { bytes: new Uint8Array(65536), maxPages: 2, isMemory64: false, isShared },
    },
  ];

  // Positive: matching sharedness links and runs cleanly
  assert.equal(instantiateModule(sharedMod.module, { limits: null, imports: mkImp(true), hooks: null }).ok, true);
  assert.equal(instantiateModule(unsharedMod.module, { limits: null, imports: mkImp(false), hooks: null }).ok, true);

  // Negative both ways: shared<-unshared AND unshared<-shared both fail closed
  const bad1 = instantiateModule(sharedMod.module, { limits: null, imports: mkImp(false), hooks: null });
  assert.equal(bad1.ok, false);
  if (!bad1.ok) assert.equal(bad1.error, "import-mismatch");

  const bad2 = instantiateModule(unsharedMod.module, { limits: null, imports: mkImp(true), hooks: null });
  assert.equal(bad2.ok, false);
  if (!bad2.ok) assert.equal(bad2.error, "import-mismatch");
});

test("deterministic single-thread wait32/wait64 handles finite virtual budget, overflow, and negative blocked-wait", () => {
  const waitMod = buildWasm({
    memory: { min: 1, max: 1, shared: true },
    funcs: [
      {
        name: "wait_finite",
        params: [T_I64],
        results: [T_I32],
        // Two waits of param 0 ns (testing cumulative virtual wait + i64::MAX overflow safety)
        body: [
          ...i32Const(0), ...i32Const(0), 0x20, 0, ...feOp(0x01, 2, 0),
          ...i32Const(0), ...i32Const(0), 0x20, 0, ...feOp(0x01, 2, 0),
          0x6a, // 2 + 2 = 4 when within budget
        ],
      },
      {
        name: "wait_inf",
        params: [],
        results: [T_I32],
        body: [...i32Const(0), ...i32Const(0), ...i64Const(-1n), ...feOp(0x01, 2, 0)],
      },
    ],
  });

  const dec = decodeWasmModule(waitMod);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  // Within virtual wait budget (2 * 400_000_000 <= 1_000_000_000): returns 4
  const inst1 = instantiateModule(dec.module, {
    limits: { maxVirtualWaitNs: 1_000_000_000 },
    imports: null,
    hooks: null,
  });
  assert.equal(inst1.ok, true);
  if (inst1.ok) {
    const r = callExport(inst1.instance, "wait_finite", [i64Val(400_000_000, 0)]);
    assert.equal(r.status, "returned");
    if (r.status === "returned") assert.equal(r.values[0]!.a, 4);
  }

  // Exceeding virtual wait budget (2 * 600_000_000 > 1_000_000_000): stops with "timeout" deterministically
  const inst2 = instantiateModule(dec.module, {
    limits: { maxVirtualWaitNs: 1_000_000_000 },
    imports: null,
    hooks: null,
  });
  assert.equal(inst2.ok, true);
  if (inst2.ok) {
    const r = callExport(inst2.instance, "wait_finite", [i64Val(600_000_000, 0)]);
    assert.equal(r.status, "stopped");
    if (r.status === "stopped") assert.equal(r.reason, "timeout");
  }

  // Overflow guard: i64::MAX (0x7fffffff_ffffffff) exceeds finite budget without wrapping
  const inst3 = instantiateModule(dec.module, {
    limits: { maxVirtualWaitNs: 1_000_000_000 },
    imports: null,
    hooks: null,
  });
  assert.equal(inst3.ok, true);
  if (inst3.ok) {
    const r = callExport(inst3.instance, "wait_finite", [i64Val(0xffffffff, 0x7fffffff)]);
    assert.equal(r.status, "stopped");
    if (r.status === "stopped") assert.equal(r.reason, "timeout");
  }

  // Negative timeout (-1): stops immediately with "blocked-wait" preserving operand stack and PC,
  // so mutating memory externally and resuming cleanly re-executes wait and returns 1 (not-equal).
  const inst4 = instantiateModule(dec.module, { limits: null, imports: null, hooks: null });
  assert.equal(inst4.ok, true);
  if (inst4.ok) {
    assert.equal(prepareCall(inst4.instance, "wait_inf", []).ok, true);
    const r = run(inst4.instance);
    assert.equal(r.status, "stopped");
    if (r.status === "stopped") assert.equal(r.reason, "blocked-wait");
    assert.equal(inst4.instance.sp, 3, "stopped wait must preserve all 3 operands on the stack");
    // External write changes [0] from 0 -> 1, then resuming completes cleanly with 1 (not-equal).
    inst4.instance.memories[0]!.bytes[0] = 1;
    const resumed = run(inst4.instance);
    assert.equal(resumed.status, "returned");
    if (resumed.status === "returned") {
      assert.equal(resumed.values.length, 1);
      assert.equal(resumed.values[0]!.a, 1);
    }
  }

  // Independent export calls reset virtualWaitNs per invocation so repeated valid calls never accumulate.
  const inst5 = instantiateModule(dec.module, {
    limits: { maxVirtualWaitNs: 1_000_000_000 },
    imports: null,
    hooks: null,
  });
  assert.equal(inst5.ok, true);
  if (inst5.ok) {
    for (let k = 0; k < 5; k++) {
      const r = callExport(inst5.instance, "wait_finite", [i64Val(400_000_000, 0)]);
      assert.equal(r.status, "returned", `independent call #${String(k)} should stay within budget`);
      if (r.status === "returned") assert.equal(r.values[0]!.a, 4);
    }
  }

  // Interference injector MUST never return 2 (timed-out) for negative-timeout (infinite) waits.
  for (let seed = 1; seed <= 32; seed++) {
    const instInf = instantiateModule(dec.module, {
      limits: null,
      imports: null,
      hooks: null,
      interference: { seed, mutateBytes: false, injectWaitNotify: true, growMemory: false },
    });
    assert.equal(instInf.ok, true);
    if (instInf.ok) {
      const r = callExport(instInf.instance, "wait_inf", []);
      assert.equal(r.status, "returned");
      if (r.status === "returned") {
        assert.equal(r.values[0]!.a, 0, `seed ${String(seed)}: negative-timeout wait must return 0 (woken), never 2`);
      }
    }
  }
});

test("seeded shared-memory interference injector replays deterministically and injects wait/notify/growth/bytes", () => {
  const mod = buildWasm({
    memory: { min: 1, max: 4, shared: true },
    funcs: [
      {
        name: "probe",
        params: [],
        results: [T_I32],
        locals: [[2, T_I32]],
        body: [
          // Loop 40 times: atomic load + wait32(timeout=0) + notify(count=3) + memory.size
          0x03, 0x40,
            ...i32Const(0), ...feOp(0x10, 2, 0),
            ...i32Const(0), ...i32Const(0), ...i64Const(0n), ...feOp(0x01, 2, 0),
            0x6a,
            ...i32Const(0), ...i32Const(3), ...feOp(0x00, 2, 0),
            0x6a,
            0x3f, 0x00,
            0x6a,
            0x20, 1, 0x6a, 0x21, 1, // acc += ...
            0x20, 0, ...i32Const(1), 0x6a, 0x22, 0, ...i32Const(40), 0x49, 0x0d, 0,
          0x0b,
          0x20, 1,
        ],
      },
    ],
  });
  const dec = decodeWasmModule(mod);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const runWithSeed = (seed: number): { val: number; finalPages: number } => {
    const inst = instantiateModule(dec.module, {
      limits: { fuel: 100_000 },
      imports: null,
      hooks: null,
      interference: { seed, mutateBytes: true, injectWaitNotify: true, growMemory: true },
    });
    assert.equal(inst.ok, true);
    if (!inst.ok) throw new Error("instantiate failed");
    const r = callExport(inst.instance, "probe", []);
    assert.equal(r.status, "returned");
    return {
      val: r.status === "returned" ? (r.values[0]!.a >>> 0) : 0,
      finalPages: Math.floor(inst.instance.memories[0]!.bytes.length / 65536),
    };
  };

  // Same seed is 100% deterministic across runs
  const a1 = runWithSeed(1337);
  const a2 = runWithSeed(1337);
  assert.deepEqual(a1, a2);
  assert.ok(a1.finalPages >= 1 && a1.finalPages <= 4);

  // Baseline without interference differs from interfered runs
  const cleanInst = instantiateModule(dec.module, { limits: { fuel: 100_000 }, imports: null, hooks: null });
  assert.equal(cleanInst.ok, true);
  if (cleanInst.ok) {
    const cleanRes = callExport(cleanInst.instance, "probe", []);
    assert.equal(cleanRes.status, "returned");
    if (cleanRes.status === "returned") {
      assert.notEqual(a1.val, cleanRes.values[0]!.a >>> 0);
    }
  }
});

test("zero trace --wasm executes and decodes 0xfe atomic mnemonics cleanly", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-trace-"));
  try {
    const m = buildWasm({
      memory: { min: 1, max: 1, shared: true },
      funcs: [
        {
          name: "inc",
          params: [],
          results: [T_I32],
          body: [
            ...i32Const(0), ...i32Const(7), ...feOp(0x1e, 2, 0), // i32.atomic.rmw.add -> 0
            0x1a,
            ...feOp(0x03, 0x00), // atomic.fence
            ...i32Const(0), ...feOp(0x10, 2, 0), // i32.atomic.load -> 7
          ],
        },
      ],
    });
    const p = join(dir, "inc.wasm");
    writeFileSync(p, m);
    const out = runCli(["trace", "--wasm", p, "--invoke", "inc"]);
    assert.equal(out.status, 0, out.stdout + out.stderr);
    const parsed = JSON.parse(out.stdout) as {
      ok: boolean;
      status: string;
      values: { dec: string }[];
      trace: { mnemonic: string }[];
    };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.status, "returned");
    assert.equal(parsed.values[0]!.dec, "7");
    const mnems = parsed.trace.map((s) => s.mnemonic);
    assert.ok(mnems.includes("i32.atomic.rmw.add"), `missing rmw.add in ${mnems.join(",")}`);
    assert.ok(mnems.includes("atomic.fence"), `missing atomic.fence in ${mnems.join(",")}`);
    assert.ok(mnems.includes("i32.atomic.load"), `missing atomic.load in ${mnems.join(",")}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
