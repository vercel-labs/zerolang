/**
 * Tests for `zero trace` support of standard Go (`GOOS=wasip1 GOARCH=wasm`) modules:
 * - deterministic `sched_yield` no-op and `poll_oneoff` clock/fd subscriptions in trace
 * - WASI reactor `_initialize` invocation before tracing another export
 * - >1 MiB module loading in trace while keeping verifier caps and the 18-function allowlist unchanged
 * - real Go `add(2, 3) = 5` and `sum` of 8 `i32`s = 36 modules when `go` is available
 * - negative controls for bad signatures, disallowed imports, verifier refusals, and oversize modules
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM_MAX_MODULE_BYTES,
  WASM32_WASI_PROFILE,
  WASI_PREVIEW1_MODULE,
  checkWasiImport,
  traceWasmModule,
  validateWasmModuleBytes,
} from "../src/wasm/index.ts";
import {
  MAX_DECODE_MODULE_BYTES,
  WasiPreview1Host,
  buildWasiPreview1Imports,
  decodeWasmModule,
  i32Val,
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

function sleb32(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  for (;;) {
    const b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    out.push(done ? b : (b | 0x80));
    if (done) break;
  }
  return out;
}

function sleb64(n: bigint): number[] {
  const out: number[] = [];
  let v = n;
  for (;;) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0);
    out.push(done ? b : (b | 0x80));
    if (done) break;
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const out: number[] = [];
  for (let i = 0; i < b.length; i++) out.push(b[i] as number);
  return [...uleb(out.length), ...out];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function wasm(...sections: (readonly number[] | Uint8Array)[]): Uint8Array {
  let total = 8;
  for (const s of sections) total += s.length;
  const out = new Uint8Array(total);
  out.set([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00], 0);
  let off = 8;
  for (const s of sections) {
    out.set(s, off);
    off += s.length;
  }
  return out;
}

const I32 = 0x7f;
const I64 = 0x7e;

function hasGoWasip1Support(): boolean {
  const probe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (probe.error !== undefined || probe.status !== 0) return false;
  const match = /go(\d+)\.(\d+)/.exec(probe.stdout);
  if (match === null) return false;
  const major = Number.parseInt(match[1]!, 10);
  const minor = Number.parseInt(match[2]!, 10);
  // `//go:wasmexport` landed in Go 1.24.
  return major > 1 || (major === 1 && minor >= 24);
}

/**
 * Hand-authored WASI module importing `sched_yield`, `poll_oneoff`, `clock_time_get`, and
 * `proc_exit`. Calls `sched_yield()` (verifying errno 0), records clock before/after two
 * `poll_oneoff` clock subscriptions (100ms vs 500ms, verifying only earliest fires and
 * virtual clock advances deterministically by 100ms), then tests an `ABSTIME` subscription,
 * and exits with code 0 on success (non-zero on any mismatch).
 */
function makeSchedYieldAndPollModule(): Uint8Array {
  // Type 0: sched_yield () -> (i32)
  // Type 1: poll_oneoff (i32, i32, i32, i32) -> (i32)
  // Type 2: clock_time_get (i32, i64, i32) -> (i32)
  // Type 3: proc_exit (i32) -> ()
  // Type 4: _start () -> ()
  const typeSec = sec(1, [
    5,
    ...funcType([], [I32]),
    ...funcType([I32, I32, I32, I32], [I32]),
    ...funcType([I32, I64, I32], [I32]),
    ...funcType([I32], []),
    ...funcType([], []),
  ]);
  const importSec = sec(2, [
    4,
    ...str(WASI_PREVIEW1_MODULE), ...str("sched_yield"), 0x00, 0,
    ...str(WASI_PREVIEW1_MODULE), ...str("poll_oneoff"), 0x00, 1,
    ...str(WASI_PREVIEW1_MODULE), ...str("clock_time_get"), 0x00, 2,
    ...str(WASI_PREVIEW1_MODULE), ...str("proc_exit"), 0x00, 3,
  ]);
  const funcSec = sec(3, [1, 4]);
  const memSec = sec(5, [1, 0x01, 1, 1]);
  const exportSec = sec(7, [
    2,
    ...str("memory"), 0x02, 0,
    ...str("_start"), 0x00, 4,
  ]);
  // Memory layout:
  //   0..95    : 2 subscriptions (48 bytes each)
  //   128..191 : out events (32 bytes each)
  //   256      : nevents (u32)
  //   264      : t0 (u64)
  //   272      : t1 (u64)
  //   280      : t2 (u64)
  const i32c = (n: number): number[] => [0x41, ...sleb32(n)];
  const i64c = (n: bigint): number[] => [0x42, ...sleb64(n)];
  const body = codeBody([], [
    // 1) sched_yield() must return 0; otherwise proc_exit(1)
    0x10, 0x00,
    0x04, 0x40,
      ...i32c(1), 0x10, 0x03,
    0x0b,

    // 2) clock_time_get(MONOTONIC=1, 0, 264)
    ...i32c(1), ...i64c(0n), ...i32c(264), 0x10, 0x02, 0x1a,

    // Sub 0 at 0: userdata=11, tag=0, clock_id=1, timeout=100_000_000 ns
    ...i32c(0), ...i32c(11), 0x36, 0x02, 0x00,
    ...i32c(16), ...i32c(1), 0x36, 0x02, 0x00,
    ...i32c(24), ...i64c(100_000_000n), 0x37, 0x03, 0x00,

    // Sub 1 at 48: userdata=22, tag=0, clock_id=1, timeout=500_000_000 ns
    ...i32c(48), ...i32c(22), 0x36, 0x02, 0x00,
    ...i32c(64), ...i32c(1), 0x36, 0x02, 0x00,
    ...i32c(72), ...i64c(500_000_000n), 0x37, 0x03, 0x00,

    // poll_oneoff(0, 128, 2, 256) must return 0
    ...i32c(0), ...i32c(128), ...i32c(2), ...i32c(256), 0x10, 0x01,
    0x04, 0x40,
      ...i32c(2), 0x10, 0x03,
    0x0b,

    // nevents must be 1 (only earliest timer fires)
    ...i32c(256), 0x28, 0x02, 0x00,
    ...i32c(1), 0x47, // != 1
    0x04, 0x40,
      ...i32c(3), 0x10, 0x03,
    0x0b,

    // event[0].userdata must be 11
    ...i32c(128), 0x28, 0x02, 0x00,
    ...i32c(11), 0x47, // != 11
    0x04, 0x40,
      ...i32c(4), 0x10, 0x03,
    0x0b,

    // 3) clock_time_get(MONOTONIC=1, 0, 272)
    ...i32c(1), ...i64c(0n), ...i32c(272), 0x10, 0x02, 0x1a,

    // 4) ABSTIME subscription at 0: deadline = t1 + 50_000_000 ns, flags = 1
    ...i32c(0), ...i32c(33), 0x36, 0x02, 0x00, // userdata = 33
    ...i32c(24),
      ...i32c(272), 0x29, 0x03, 0x00,         // load t1
      ...i64c(50_000_000n),
      0x7c,                                   // i64.add
    0x37, 0x03, 0x00,
    ...i32c(40), ...i32c(1), 0x3b, 0x01, 0x00, // i32.store16 flags=1 at offset 40

    // poll_oneoff(0, 128, 1, 256)
    ...i32c(0), ...i32c(128), ...i32c(1), ...i32c(256), 0x10, 0x01,
    0x04, 0x40,
      ...i32c(5), 0x10, 0x03,
    0x0b,

    // clock_time_get(MONOTONIC=1, 0, 280)
    ...i32c(1), ...i64c(0n), ...i32c(280), 0x10, 0x02, 0x1a,

    // proc_exit(0)
    ...i32c(0), 0x10, 0x03,
  ]);
  const codeSec = sec(10, [1, ...body]);
  return wasm(typeSec, importSec, funcSec, memSec, exportSec, codeSec);
}

/**
 * Hand-authored WASI reactor module exporting `_initialize: () -> ()` and `add: (i32, i32) -> i32`.
 * Imports `sched_yield` and `poll_oneoff`. `add` traps with `unreachable` unless `_initialize` ran,
 * and `_initialize` traps if called a second time. Optionally pads with a custom section to test
 * >1 MiB module loading.
 */
function makeWasiReactorAddModule(customPadBytes: number = 0): Uint8Array {
  // Type 0: sched_yield () -> (i32)
  // Type 1: poll_oneoff (i32, i32, i32, i32) -> (i32)
  // Type 2: _initialize () -> ()
  // Type 3: add (i32, i32) -> (i32)
  const typeSec = sec(1, [
    4,
    ...funcType([], [I32]),
    ...funcType([I32, I32, I32, I32], [I32]),
    ...funcType([], []),
    ...funcType([I32, I32], [I32]),
  ]);
  const importSec = sec(2, [
    2,
    ...str(WASI_PREVIEW1_MODULE), ...str("sched_yield"), 0x00, 0,
    ...str(WASI_PREVIEW1_MODULE), ...str("poll_oneoff"), 0x00, 1,
  ]);
  const funcSec = sec(3, [2, 2, 3]);
  const memSec = sec(5, [1, 0x01, 1, 1]);
  // Mutable global 0: initialized flag (i32 = 0)
  const globalSec = sec(6, [1, I32, 0x01, 0x41, 0x00, 0x0b]);
  const exportSec = sec(7, [
    3,
    ...str("memory"), 0x02, 0,
    ...str("_initialize"), 0x00, 2,
    ...str("add"), 0x00, 3,
  ]);
  const initBody = codeBody([], [
    // Trap if already initialized (detects accidental double-init)
    0x23, 0x00,
    0x04, 0x40,
      0x00, // unreachable
    0x0b,
    // Call sched_yield() and assert errno == 0
    0x10, 0x00,
    0x04, 0x40,
      0x00,
    0x0b,
    0x41, 0x01, 0x24, 0x00, // global.set 0 = 1
  ]);
  const addBody = codeBody([], [
    // Trap unless _initialize ran
    0x23, 0x00, 0x45, // global.get 0; i32.eqz
    0x04, 0x40,
      0x00, // unreachable
    0x0b,
    0x20, 0x00, 0x20, 0x01, 0x6a, // local.get 0 + local.get 1
  ]);
  const codeSec = sec(10, [2, ...initBody, ...addBody]);
  if (customPadBytes > 0) {
    const padName = str("pad");
    const customPayload = new Uint8Array(padName.length + customPadBytes);
    customPayload.set(padName, 0);
    const header = [0x00, ...uleb(customPayload.length)];
    const customSec = new Uint8Array(header.length + customPayload.length);
    customSec.set(header, 0);
    customSec.set(customPayload, header.length);
    return wasm(typeSec, importSec, funcSec, memSec, globalSec, exportSec, codeSec, customSec);
  }
  return wasm(typeSec, importSec, funcSec, memSec, globalSec, exportSec, codeSec);
}

/**
 * Minimal WASI module importing one arbitrary `wasi_snapshot_preview1.<name>` function with a
 * caller-supplied signature, for negative import/signature tests.
 */
function makeSingleWasiImportModule(
  name: string,
  params: readonly number[],
  results: readonly number[],
): Uint8Array {
  const typeSec = sec(1, [
    2,
    ...funcType(params, results),
    ...funcType([], []),
  ]);
  const importSec = sec(2, [
    1,
    ...str(WASI_PREVIEW1_MODULE), ...str(name), 0x00, 0,
  ]);
  const funcSec = sec(3, [1, 1]);
  const memSec = sec(5, [1, 0x01, 1, 1]);
  const exportSec = sec(7, [
    2,
    ...str("memory"), 0x02, 0,
    ...str("_start"), 0x00, 1,
  ]);
  const codeSec = sec(10, [1, ...codeBody([], [])]);
  return wasm(typeSec, importSec, funcSec, memSec, exportSec, codeSec);
}

test("trace supports sched_yield no-op and deterministic poll_oneoff clock subscriptions", () => {
  const mod = makeSchedYieldAndPollModule();
  const r1 = traceWasmModule(mod, {
    wasiClockStartNs: 1_000_000_000n,
    memDump: { offset: 264, len: 24 },
  });
  const r2 = traceWasmModule(mod, {
    wasiClockStartNs: 1_000_000_000n,
    memDump: { offset: 264, len: 24 },
  });

  assert.equal(r1.ok, true, r1.detail ?? "");
  assert.equal(r1.status, "exited");
  assert.equal(r1.wasi?.exitCode, 0);
  assert.ok(r1.wasi?.importedFunctions.includes("sched_yield"));
  assert.ok(r1.wasi?.importedFunctions.includes("poll_oneoff"));
  assert.ok(r1.memDumpHex !== null);
  assert.equal(r1.memDumpHex, r2.memDumpHex, "repeated runs with deterministic clock must match identically");
  assert.equal(r1.steps, r2.steps);

  const buf = Buffer.from(r1.memDumpHex!, "hex");
  const t0 = buf.readBigUInt64LE(0);
  const t1 = buf.readBigUInt64LE(8);
  const t2 = buf.readBigUInt64LE(16);
  // First clock_time_get bumps +1000ns, poll_oneoff advances by 100ms, second clock_time_get bumps +1000ns.
  assert.equal(t1 - t0, 100_001_000n);
  // ABSTIME subscription for t1 + 50ms advances by 50ms, third clock_time_get bumps +1000ns.
  assert.equal(t2 - t1, 50_001_000n);
});

test("trace invokes WASI reactor _initialize once before tracing another export and supports >1 MiB modules", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zerolang-trace-wasip1-"));
  try {
    // 1. Small reactor module: tracing `add(2, 3)` auto-runs `_initialize` and returns 5.
    const smallMod = makeWasiReactorAddModule(0);
    const smallPath = join(scratch, "reactor-small.wasm");
    writeFileSync(smallPath, smallMod);

    const cliAdd = runCli([
      "trace", "--wasm", smallPath, "--invoke", "add", "--arg", "i32:2", "--arg", "i32:3", "--json",
    ]);
    assert.equal(cliAdd.status, 0, cliAdd.stdout + cliAdd.stderr);
    const addReport = JSON.parse(cliAdd.stdout) as {
      ok: boolean;
      status: string;
      values: { type: string; dec: string }[];
      wasi: { importedFunctions: string[] };
    };
    assert.equal(addReport.ok, true);
    assert.equal(addReport.status, "returned");
    assert.equal(addReport.values[0]?.type, "i32");
    assert.equal(addReport.values[0]?.dec, "5");
    assert.ok(addReport.wasi.importedFunctions.includes("sched_yield"));
    assert.ok(addReport.wasi.importedFunctions.includes("poll_oneoff"));

    // 2. Explicitly invoking `_initialize` must NOT double-invoke it (double-init traps).
    const cliInit = runCli([
      "trace", "--wasm", smallPath, "--invoke", "_initialize", "--json",
    ]);
    assert.equal(cliInit.status, 0, cliInit.stdout + cliInit.stderr);
    const initReport = JSON.parse(cliInit.stdout) as { ok: boolean; status: string };
    assert.equal(initReport.ok, true);
    assert.equal(initReport.status, "returned");

    // 3. >1 MiB module (1.5 MiB): trace loads and runs it cleanly; verifier still enforces 1 MiB cap.
    const largeMod = makeWasiReactorAddModule(1_500_000);
    assert.ok(largeMod.length > WASM_MAX_MODULE_BYTES, "fixture must exceed 1 MiB verifier cap");
    assert.ok(largeMod.length < MAX_DECODE_MODULE_BYTES, "fixture must fit within trace decode cap");
    const largePath = join(scratch, "reactor-large.wasm");
    writeFileSync(largePath, largeMod);

    const cliLarge = runCli([
      "trace", "--wasm", largePath, "--invoke", "add", "--arg", "i32:2", "--arg", "i32:3", "--json",
    ]);
    assert.equal(cliLarge.status, 0, cliLarge.stdout + cliLarge.stderr);
    const largeReport = JSON.parse(cliLarge.stdout) as {
      ok: boolean;
      values: { dec: string }[];
    };
    assert.equal(largeReport.ok, true);
    assert.equal(largeReport.values[0]?.dec, "5");

    const cliVerifyLarge = runCli([
      "validate-wasm", "--target", "wasm32-wasi", "--wasm", largePath, "--json",
    ]);
    assert.equal(cliVerifyLarge.status, 1);
    const verifyLarge = JSON.parse(cliVerifyLarge.stdout) as { ok: boolean; code: string };
    assert.equal(verifyLarge.ok, false);
    assert.equal(verifyLarge.code, "module-too-large");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("negative controls: bad signatures, disallowed WASI imports, verifier safety profile, and oversize caps fail closed", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zerolang-trace-wasip1-neg-"));
  try {
    // 1. Signature mismatches on sched_yield and poll_oneoff fail closed with import-signature-mismatch.
    const badYieldParam = makeSingleWasiImportModule("sched_yield", [I32], [I32]);
    const rBadYield1 = traceWasmModule(badYieldParam);
    assert.equal(rBadYield1.ok, false);
    assert.equal(rBadYield1.code, "import-signature-mismatch");

    const badYieldVoid = makeSingleWasiImportModule("sched_yield", [], []);
    const rBadYield2 = traceWasmModule(badYieldVoid);
    assert.equal(rBadYield2.ok, false);
    assert.equal(rBadYield2.code, "import-signature-mismatch");

    const badPollSig = makeSingleWasiImportModule("poll_oneoff", [I32, I32], [I32]);
    const rBadPoll = traceWasmModule(badPollSig);
    assert.equal(rBadPoll.ok, false);
    assert.equal(rBadPoll.code, "import-signature-mismatch");

    // 2. Disallowed WASI imports (sockets, signals, ungranted fs-write, mutating fd flags) still fail closed in trace.
    const disallowed: readonly (readonly [string, readonly number[], readonly number[]])[] = [
      ["sock_accept", [I32, I32, I32], [I32]],
      ["proc_raise", [I32], [I32]],
      ["fd_fdstat_set_flags", [I32, I32], [I32]],
      ["path_create_directory", [I32, I32, I32], [I32]],
    ];
    for (const [name, params, results] of disallowed) {
      const rep = traceWasmModule(makeSingleWasiImportModule(name, params, results));
      assert.equal(rep.ok, false, `${name} must remain refused in trace`);
      assert.equal(rep.code, "import-not-allowed", `${name} refusal code`);
    }

    // 3. Verifier safety profile still refuses sched_yield and poll_oneoff even on small modules.
    const yieldCheck = checkWasiImport(WASI_PREVIEW1_MODULE, "sched_yield", { params: [], results: ["i32"] });
    assert.equal(yieldCheck.ok, false);
    if (yieldCheck.ok === false) assert.equal(yieldCheck.code, "import-not-allowed");

    const pollCheck = checkWasiImport(WASI_PREVIEW1_MODULE, "poll_oneoff", {
      params: ["i32", "i32", "i32", "i32"],
      results: ["i32"],
    });
    assert.equal(pollCheck.ok, false);
    if (pollCheck.ok === false) assert.equal(pollCheck.code, "import-not-allowed");

    const smallReactor = makeWasiReactorAddModule(0);
    const valRes = validateWasmModuleBytes(Array.from(smallReactor), { profile: WASM32_WASI_PROFILE });
    assert.equal(valRes.ok, false);
    assert.equal(valRes.code, "import-not-allowed");

    // 4. Strict buildWasiPreview1Imports (without allowTraceRuntimeImports) still refuses sched_yield and poll_oneoff.
    const decSmall = decodeWasmModule(smallReactor);
    assert.equal(decSmall.ok, true);
    if (decSmall.ok) {
      const strictRes = buildWasiPreview1Imports(decSmall.module, {});
      assert.equal(strictRes.ok, false);
      if (strictRes.ok === false) assert.equal(strictRes.code, "import-not-allowed");
    }

    // 5. poll_oneoff bounds: nsubs=0, nsubs=65 -> EINVAL (28); OOB pointer -> EFAULT (21).
    const host = new WasiPreview1Host({ allowTraceRuntimeImports: true });
    try {
      const mem = new Uint8Array(4096);
      const pollFn = host.makeHostFunc("poll_oneoff");
      const yieldFn = host.makeHostFunc("sched_yield");
      assert.ok(pollFn !== null && yieldFn !== null);
      const yRes = yieldFn.call([], mem);
      assert.equal(yRes.ok, true);
      if (yRes.ok) assert.equal(yRes.values[0]!.a, 0);

      const zeroSubs = pollFn.call([i32Val(0), i32Val(64), i32Val(0), i32Val(128)], mem);
      assert.equal(zeroSubs.ok, true);
      if (zeroSubs.ok) assert.equal(zeroSubs.values[0]!.a, 28);

      const tooManySubs = pollFn.call([i32Val(0), i32Val(64), i32Val(65), i32Val(128)], mem);
      assert.equal(tooManySubs.ok, true);
      if (tooManySubs.ok) assert.equal(tooManySubs.values[0]!.a, 28);

      const oobPtr = pollFn.call([i32Val(4090), i32Val(64), i32Val(1), i32Val(128)], mem);
      assert.equal(oobPtr.ok, true);
      if (oobPtr.ok) assert.equal(oobPtr.values[0]!.a, 21);
    } finally {
      host.closeAll();
    }

    // 6. Module exceeding MAX_DECODE_MODULE_BYTES (16 MiB) still fails closed in zero trace.
    const hugePath = join(scratch, "over-16m.wasm");
    writeFileSync(hugePath, Buffer.alloc(0));
    truncateSync(hugePath, MAX_DECODE_MODULE_BYTES + 1);
    const cliHuge = runCli(["trace", "--wasm", hugePath, "--json"]);
    assert.equal(cliHuge.status, 1);
    const hugeReport = JSON.parse(cliHuge.stdout) as { ok: boolean; code: string };
    assert.equal(hugeReport.ok, false);
    assert.equal(hugeReport.code, "decode-error");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test(
  "trace runs standard Go (GOOS=wasip1 GOARCH=wasm) add(2,3)=5 and sum-of-8-i32=36 modules",
  { skip: !hasGoWasip1Support() },
  () => {
    const scratch = mkdtempSync(join(tmpdir(), "zerolang-go-wasip1-"));
    try {
      const addSrc = join(scratch, "add.go");
      const addWasm = join(scratch, "add.wasm");
      writeFileSync(
        addSrc,
        [
          "package main",
          "",
          "//go:wasmexport add",
          "func add(a, b int32) int32 {",
          "\treturn a + b",
          "}",
          "",
          "func main() {}",
          "",
        ].join("\n"),
      );

      const sumSrc = join(scratch, "sum.go");
      const sumWasm = join(scratch, "sum.wasm");
      writeFileSync(
        sumSrc,
        [
          "package main",
          "",
          'import "unsafe"',
          "",
          "//go:wasmexport sum8",
          "func sum8(ptr uint32, n uint32) int32 {",
          "\tvar total int32",
          "\tbase := uintptr(ptr)",
          "\tfor i := uint32(0); i < n; i++ {",
          "\t\ttotal += *(*int32)(unsafe.Pointer(base + uintptr(i)*4))",
          "\t}",
          "\treturn total",
          "}",
          "",
          "func main() {}",
          "",
        ].join("\n"),
      );

      const cmdSrc = join(scratch, "add_cmd.go");
      const cmdWasm = join(scratch, "add_cmd.wasm");
      writeFileSync(
        cmdSrc,
        [
          "package main",
          "",
          "func add(a, b int32) int32 { return a + b }",
          "",
          "func main() { println(add(2, 3)) }",
          "",
        ].join("\n"),
      );

      const goEnv = { ...process.env, GOOS: "wasip1", GOARCH: "wasm" };
      for (const [args, label] of [
        [["build", "-buildmode=c-shared", "-o", addWasm, addSrc], "go build add.wasm"],
        [["build", "-buildmode=c-shared", "-o", sumWasm, sumSrc], "go build sum.wasm"],
        [["build", "-o", cmdWasm, cmdSrc], "go build add_cmd.wasm"],
      ] as const) {
        const res = spawnSync("go", [...args], { env: goEnv, encoding: "utf8" });
        assert.equal(res.status, 0, `${label} failed: ${res.stdout}\n${res.stderr}`);
      }

      // 1. Go reactor add(2, 3) = 5
      const addCli = runCli([
        "trace", "--wasm", addWasm, "--invoke", "add", "--arg", "i32:2", "--arg", "i32:3", "--max-steps", "32", "--json",
      ]);
      assert.equal(addCli.status, 0, addCli.stdout + addCli.stderr);
      const addRep = JSON.parse(addCli.stdout) as {
        ok: boolean;
        status: string;
        values: { type: string; dec: string }[];
        steps: number;
        wasi: { importedFunctions: string[] };
      };
      assert.equal(addRep.ok, true);
      assert.equal(addRep.status, "returned");
      assert.equal(addRep.values[0]?.type, "i32");
      assert.equal(addRep.values[0]?.dec, "5");
      assert.ok(addRep.steps > 0);
      assert.ok(addRep.wasi.importedFunctions.includes("sched_yield"));
      assert.ok(addRep.wasi.importedFunctions.includes("poll_oneoff"));

      // 2. Go reactor sum8([1..8]) = 36 via --mem-write
      const sumCli = runCli([
        "trace",
        "--wasm", sumWasm,
        "--invoke", "sum8",
        "--mem-write", "1024:0100000002000000030000000400000005000000060000000700000008000000",
        "--arg", "i32:1024",
        "--arg", "i32:8",
        "--max-steps", "32",
        "--json",
      ]);
      assert.equal(sumCli.status, 0, sumCli.stdout + sumCli.stderr);
      const sumRep = JSON.parse(sumCli.stdout) as {
        ok: boolean;
        status: string;
        values: { type: string; dec: string }[];
        steps: number;
      };
      assert.equal(sumRep.ok, true);
      assert.equal(sumRep.status, "returned");
      assert.equal(sumRep.values[0]?.type, "i32");
      assert.equal(sumRep.values[0]?.dec, "36");
      assert.ok(sumRep.steps > 0);

      // 3. Go command _start printing 5
      const cmdCli = runCli(["trace", "--wasm", cmdWasm, "--max-steps", "16", "--json"]);
      assert.equal(cmdCli.status, 0, cmdCli.stdout + cmdCli.stderr);
      const cmdRep = JSON.parse(cmdCli.stdout) as {
        ok: boolean;
        status: string;
        wasi: { exitCode: number; stderrHex: string };
      };
      assert.equal(cmdRep.ok, true);
      assert.equal(cmdRep.status, "exited");
      assert.equal(cmdRep.wasi.exitCode, 0);
      assert.equal(Buffer.from(cmdRep.wasi.stderrHex, "hex").toString("utf8"), "5\n");

      // 4. Verifier still rejects the Go module (>1 MiB and outside 18-function allowlist).
      const valCli = runCli(["validate-wasm", "--target", "wasm32-wasi", "--wasm", addWasm, "--json"]);
      assert.equal(valCli.status, 1);
      const valRep = JSON.parse(valCli.stdout) as { ok: boolean; code: string };
      assert.equal(valRep.ok, false);
      assert.equal(valRep.code, "module-too-large");
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  },
);

test("CLI: trace --wasm --allow-runtime-wasi enables fail-closed fd_fdstat_set_flags while keeping default trace strict", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-trace-rt-wasi-"));
  try {
    // Module importing wasi_snapshot_preview1.fd_fdstat_set_flags(i32, i32) -> i32
    // and exporting probe(fd, flags) -> i32.
    const validMod = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [1, ...funcType([0x7f, 0x7f], [0x7f])]),
      ...sec(2, [1, ...str("wasi_snapshot_preview1"), ...str("fd_fdstat_set_flags"), 0x00, 0]),
      ...sec(3, [1, 0]),
      ...sec(5, [1, 0x01, 1, 1]),
      ...sec(7, [2, ...str("memory"), 0x02, 0, ...str("probe"), 0x00, 1]),
      ...sec(10, [1, ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x10, 0x00])]),
    ]);
    const validPath = join(dir, "setflags.wasm");
    writeFileSync(validPath, validMod);

    // 1. Default trace without --allow-runtime-wasi fails closed with import-not-allowed.
    const strictCli = runCli(["trace", "--wasm", validPath, "--invoke", "probe", "--arg", "i32:1", "--arg", "i32:0", "--json"]);
    assert.equal(strictCli.status, 1, strictCli.stdout + strictCli.stderr);
    const strictRep = JSON.parse(strictCli.stdout) as { ok: boolean; code: string };
    assert.equal(strictRep.ok, false);
    assert.equal(strictRep.code, "import-not-allowed");

    // 2. Opt-in --allow-runtime-wasi returns ENOTSUP (58) on valid fd=1, EBADF (8) on invalid fd=99, EINVAL (28) on bad flags=0xff.
    const cases: readonly [number, number, string][] = [
      [1, 0, "58"],
      [99, 0, "8"],
      [1, 0xff, "28"],
    ];
    for (const [fd, flags, expectedErrno] of cases) {
      const okCli = runCli([
        "trace", "--wasm", validPath, "--allow-runtime-wasi",
        "--invoke", "probe", "--arg", `i32:${String(fd)}`, "--arg", `i32:${String(flags)}`, "--json",
      ]);
      assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
      const rep = JSON.parse(okCli.stdout) as { ok: boolean; status: string; values: { dec: string }[] };
      assert.equal(rep.ok, true);
      assert.equal(rep.status, "returned");
      assert.equal(rep.values[0]?.dec, expectedErrno);
    }

    // 3. Negative: bad signature for fd_fdstat_set_flags fails closed even with --allow-runtime-wasi.
    const badSigMod = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [2, ...funcType([0x7f], [0x7f]), ...funcType([], [])]),
      ...sec(2, [1, ...str("wasi_snapshot_preview1"), ...str("fd_fdstat_set_flags"), 0x00, 0]),
      ...sec(3, [1, 1]),
      ...sec(5, [1, 0x01, 1, 1]),
      ...sec(7, [2, ...str("memory"), 0x02, 0, ...str("_start"), 0x00, 1]),
      ...sec(10, [1, ...codeBody([], [])]),
    ]);
    const badSigPath = join(dir, "badsig.wasm");
    writeFileSync(badSigPath, badSigMod);
    const badSigCli = runCli(["trace", "--wasm", badSigPath, "--allow-runtime-wasi", "--json"]);
    assert.equal(badSigCli.status, 1, badSigCli.stdout + badSigCli.stderr);
    assert.equal((JSON.parse(badSigCli.stdout) as { code: string }).code, "import-signature-mismatch");

    // 4. Negative: unlisted WASI import (path_unlink_file) still fails closed with --allow-runtime-wasi.
    const unlistedMod = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, [2, ...funcType([0x7f, 0x7f, 0x7f], [0x7f]), ...funcType([], [])]),
      ...sec(2, [1, ...str("wasi_snapshot_preview1"), ...str("path_unlink_file"), 0x00, 0]),
      ...sec(3, [1, 1]),
      ...sec(5, [1, 0x01, 1, 1]),
      ...sec(7, [2, ...str("memory"), 0x02, 0, ...str("_start"), 0x00, 1]),
      ...sec(10, [1, ...codeBody([], [])]),
    ]);
    const unlistedPath = join(dir, "unlisted.wasm");
    writeFileSync(unlistedPath, unlistedMod);
    const unlistedCli = runCli(["trace", "--wasm", unlistedPath, "--allow-runtime-wasi", "--json"]);
    assert.equal(unlistedCli.status, 1, unlistedCli.stdout + unlistedCli.stderr);
    assert.equal((JSON.parse(unlistedCli.stdout) as { code: string }).code, "import-not-allowed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
