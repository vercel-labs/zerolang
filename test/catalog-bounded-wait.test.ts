import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  WASM32_BROWSER_THREADS_PROFILE,
  runCooperativeThreads,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { decodeWasmModule, i32Val } from "../src/wasm/interp/index.ts";
import { ROOT, runCli } from "./harness.ts";

const BUNDLE_DIR = join(ROOT, "catalog/wasm/bounded_wait32@0.0.0");
const HEX_PATH = join(BUNDLE_DIR, "src/wasm32/bounded_wait32.hex");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function loadBoundedWaitBytes(): Uint8Array {
  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

/**
 * Helper multi-thread module combining `bounded_wait32` (func 0) with a notifier worker (func 1)
 * that optionally performs a spurious notify before writing the new value and notifying again.
 */
function makeNotifierHarness(spuriousFirst: boolean): Uint8Array {
  const uleb = (v: number): number[] => {
    const out: number[] = [];
    let x = v >>> 0;
    do {
      let b = x & 0x7f;
      x >>>= 7;
      if (x !== 0) b |= 0x80;
      out.push(b);
    } while (x !== 0);
    return out;
  };
  const str = (s: string): number[] => {
    const b = Array.from(Buffer.from(s, "utf8"));
    return [...uleb(b.length), ...b];
  };
  const sec = (id: number, body: readonly number[]): number[] => [id, ...uleb(body.length), ...body];

  // Reuse the exact authored body bytes of bounded_wait32 from the catalog bundle (offset 0x41..0xb2 = 114 bytes)
  const catBytes = loadBoundedWaitBytes();
  const bwBody = Array.from(catBytes.slice(0x41));

  // Notifier func: () -> ()
  // Executes a few nops so waiter blocks first, optionally notifies without changing [0],
  // then atomically stores 42 at [0] and notifies [0].
  const notifierInsns: number[] = [
    0x00, // 0 locals
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // 8 nops so waiter enters wait32
  ];
  if (spuriousFirst) {
    notifierInsns.push(
      0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00, 0x1a, // spurious notify([0], 1) while [0] == 0
      0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // let waiter re-check and wait again
    );
  }
  notifierInsns.push(
    0x41, 0, 0x41, 42, 0xfe, 0x17, 0x02, 0x00, // i32.atomic.store [0] = 42
    0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00, 0x1a, // memory.atomic.notify([0], 1)
    0x0b,
  );

  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...sec(1, [
    2,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type 0: bounded_wait32
    0x60, 0, 0, // type 1: notifier
  ]));
  out.push(...sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x03, 1, 1]));
  out.push(...sec(3, [2, 0, 1]));
  out.push(...sec(7, [2, ...str("bounded_wait32"), 0x00, 0, ...str("notifier"), 0x00, 1]));
  out.push(...sec(10, [2, ...uleb(bwBody.length), ...bwBody, ...uleb(notifierInsns.length), ...notifierInsns]));
  return new Uint8Array(out);
}

test("wasm/bounded_wait32@0.0.0 validates, verifies statically, passes fmt/lint, and fails closed on tamper", () => {
  const val = runCli(["catalog", "validate", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(val.status, 0, val.stdout + val.stderr);
  const valRep = JSON.parse(val.stdout) as { ok: boolean; code: string; kind: string; codeBytes: number };
  assert.equal(valRep.ok, true);
  assert.equal(valRep.code, "valid");
  assert.equal(valRep.kind, "routine");
  assert.equal(valRep.codeBytes, 179);

  const ver = runCli(["catalog", "verify", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(ver.status, 0, ver.stdout + ver.stderr);
  const verRep = JSON.parse(ver.stdout) as { ok: boolean; code: string; facts: { loops: number } };
  assert.equal(verRep.ok, true);
  assert.equal(verRep.code, "verified");
  assert.equal(verRep.facts.loops, 1);

  const fmt = runCli(["fmt", "--target", "wasm32-browser-threads", "--file", HEX_PATH, "--check"]);
  assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

  const lint = runCli(["lint", "--target", "wasm32-browser-threads", "--file", HEX_PATH]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);

  // Tamper check fails closed
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-tamper-"));
  const copy = join(tmp, "bounded_wait32@0.0.0");
  try {
    cpSync(BUNDLE_DIR, copy, { recursive: true });
    const h = join(copy, "src/wasm32/bounded_wait32.hex");
    writeFileSync(h, readFileSync(h, "utf8") + "; tampered\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("blocking wait on main thread errors clearly instruct declaring the module worker-only", () => {
  const bytes = loadBoundedWaitBytes();

  // 1. Static verifier without --worker-only
  const staticRes = verifyWasmModuleLeaf(Array.from(bytes), { profile: WASM32_BROWSER_THREADS_PROFILE });
  assert.equal(staticRes.ok, false);
  assert.equal(staticRes.code, "browser-main-thread-wait-disallowed");
  assert.ok(staticRes.message.includes("worker-only"), `expected worker-only guidance, got: ${staticRes.message}`);
  assert.ok(staticRes.message.includes("--worker-only"), `expected --worker-only flag, got: ${staticRes.message}`);

  // 2. Cooperative scheduler with mainThreadNoWait traps tid 0 with worker-only guidance
  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const schedRes = runCooperativeThreads(dec.module, {
    threadPlan: [{ tid: 0, exportName: "bounded_wait32", args: [i32Val(0), i32Val(0), i32Val(1000), i32Val(2)] }],
    mainThreadNoWait: true,
  });
  assert.equal(schedRes.ok, true);
  if (schedRes.ok) {
    assert.equal(schedRes.workers[0]?.trap, "atomic-wait-on-main-thread");
    assert.ok(
      (schedRes.workers[0]?.trapDetail ?? "").includes("worker-only"),
      `expected worker-only guidance, got: ${String(schedRes.workers[0]?.trapDetail)}`,
    );
  }

  // 3. Experimental prove under interference-havoc with main blocking context
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-main-"));
  try {
    const wasmPath = join(tmp, "bw32.wasm");
    writeFileSync(wasmPath, bytes);
    const proveMain = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", wasmPath,
      "--func", "bounded_wait32",
      "--spec", join(BUNDLE_DIR, "spec.json"),
      "--hints", join(BUNDLE_DIR, "proof/wasm32/proof.json"),
      "--concurrency-model", "interference-havoc",
      "--blocking-context", "main",
      "--no-cache",
    ]);
    assert.equal(proveMain.status, 1);
    const rep = JSON.parse(proveMain.stdout) as { code: string; message: string };
    assert.equal(rep.code, "prove-wait-requires-worker-context");
    assert.ok(rep.message.includes("worker-only"), `expected worker-only guidance, got: ${rep.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("wasm/bounded_wait32@0.0.0 executes all public cases plus cooperative notify and spurious-wake retry", () => {
  const bytes = loadBoundedWaitBytes();
  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const pub = JSON.parse(readFileSync(join(BUNDLE_DIR, "tests/public.json"), "utf8")) as {
    cases: { name: string; mem_writes: { offset: number; hex: string }[]; args: string[]; expected: string }[];
  };
  for (const tc of pub.cases) {
    const initWrites = tc.mem_writes.map((w) => ({
      offset: w.offset,
      bytes: Array.from(Buffer.from(w.hex, "hex")),
    }));
    const args = tc.args.map((a) => i32Val(Number(a.slice(4))));
    const expected = Number(tc.expected.slice(4)) | 0;
    const res = runCooperativeThreads(dec.module, {
      threadPlan: [{ tid: 0, exportName: "bounded_wait32", args }],
      initialWrites: initWrites,
      nsPerStep: 100,
    });
    assert.equal(res.ok, true, `${tc.name}: ${res.ok ? "" : res.message}`);
    if (res.ok) {
      assert.equal(res.status, "completed", tc.name);
      assert.equal(res.workers[0]?.status, "returned", tc.name);
      const got = (res.workers[0]?.values[0]?.a ?? 0) | 0;
      assert.equal(got, expected, `${tc.name}: expected ${expected}, got ${got}`);
    }
  }

  // Cooperative notify wakeup (normal and after a spurious notify without changing value)
  for (const spuriousFirst of [false, true]) {
    const hDec = decodeWasmModule(makeNotifierHarness(spuriousFirst));
    assert.equal(hDec.ok, true);
    if (!hDec.ok) continue;
    const res = runCooperativeThreads(hDec.module, {
      threadPlan: [
        { tid: 0, exportName: "bounded_wait32", args: [i32Val(0), i32Val(0), i32Val(50000), i32Val(4)] },
        { tid: 1, exportName: "notifier", args: [] },
      ],
      nsPerStep: 100,
    });
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.status, "completed");
      assert.equal(res.workers[0]?.status, "returned");
      assert.equal((res.workers[0]?.values[0]?.a ?? 0) | 0, 1, `spuriousFirst=${String(spuriousFirst)} must return 1`);
    }
  }
});

test("wasm/bounded_wait32@0.0.0 discharges Z3 proof under interference-havoc --blocking-context worker", { skip: !HAS_Z3 }, () => {
  const bytes = loadBoundedWaitBytes();
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-z3-"));
  try {
    const wasmPath = join(tmp, "bw32.wasm");
    writeFileSync(wasmPath, bytes);
    const res = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", wasmPath,
      "--func", "bounded_wait32",
      "--spec", join(BUNDLE_DIR, "spec.json"),
      "--hints", join(BUNDLE_DIR, "proof/wasm32/proof.json"),
      "--concurrency-model", "interference-havoc",
      "--blocking-context", "worker",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rep = JSON.parse(res.stdout) as { ok: boolean; verdict: string; blocking_context: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
    assert.equal(rep.blocking_context, "worker");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
