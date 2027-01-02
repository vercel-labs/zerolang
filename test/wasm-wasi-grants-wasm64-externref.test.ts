/**
 * Positive and negative tests for:
 * - WASI preview1 opt-in capability grants (`fs-write`, `poll`) plumbed through
 *   `validateWasmImportForProfile`, `validateWasmModuleBytes`, `verifyWasmModuleLeaf`,
 *   `wasm-cache`, and CLI (`validate-wasm`, `verify-wasm-leaf`, and `--scope`).
 * - Harmless read-only WASI preview1 baseline ops (`fd_pread`, `fd_tell`, `clock_res_get`,
 *   `sched_yield`) in both static verification and the built-in WASI runtime host.
 * - `wasm64-wasi` target and `zerolang-wasm64-wasi-v1` profile (Memory64 + WASI preview1).
 * - Opaque `externref` handling in `wrapBoundedBrowserHostCallback` while preserving
 *   `opaque-ref-memory-access` and `declared_spans` isolation.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  BROWSER_HOST_IMPORTS_SCHEMA,
  WASI_OPTIN_ALLOWLIST,
  WASI_PREVIEW1_MODULE,
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_WASI_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_WASI_MAX_MEMORY_PAGES,
  WASM64_WASI_PROFILE,
  WASM64_WASI_TARGET,
  checkWasiImport,
  findWasmTemplate,
  materializeWasmTemplate,
  parseBrowserHostImportsJson,
  validateWasmImportForProfile,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
  wrapBoundedBrowserHostCallback,
  type BrowserHostImportSpec,
  type WasiCapabilityGrant,
  type WasmFuncType,
  type WasmImport,
} from "../src/wasm/index.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { decodeWasmModule as decodeInterpModule } from "../src/wasm/interp/decode.ts";
import { callExport, instantiateModule } from "../src/wasm/interp/engine.ts";
import {
  DEFAULT_LIMITS,
  VAL_EXTERNREF,
  VAL_I32,
  externRefVal,
  i32Val,
  i64Val,
  type ImportEntry,
} from "../src/wasm/interp/types.ts";
import { WasiPreview1Host } from "../src/wasm/interp/wasi-host.ts";
import { traceWasmModule } from "../src/wasm/trace.ts";
import { buildWasmModuleCacheKey } from "../src/wasm/wasm-cache.ts";
import { EMPTY_WASM_FEATURES } from "../src/wasm/types.ts";
import { runCli } from "./harness.ts";

const I32 = 0x7f;
const I64 = 0x7e;
const EXTERNREF = 0x6f;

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

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function vec(items: readonly (readonly number[])[]): number[] {
  const out = [...uleb(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function str(s: string): number[] {
  const b = [...Buffer.from(s, "utf8")];
  return [...uleb(b.length), ...b];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function buildWasm(sections: readonly (readonly number[])[]): number[] {
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

function memLimits(is64: boolean, min: number, max: number | null, shared = false): number[] {
  if (max === null) {
    return [is64 ? 0x04 : 0x00, ...uleb(min)];
  }
  const flags = (is64 ? 0x04 : 0x00) | (shared ? 0x02 : 0x00) | 0x01;
  return [flags, ...uleb(min), ...uleb(max)];
}

/** Module importing one WASI function and calling it from `_start`. */
function makeWasiCallModule(opts: {
  is64?: boolean;
  memMin?: number;
  memMax?: number | null;
  shared?: boolean;
  importMod?: string;
  importName: string;
  params: readonly number[];
  results: readonly number[];
  bodyInsns: readonly number[];
  dataSegs?: readonly (readonly number[])[];
}): number[] {
  const is64 = opts.is64 === true;
  const typeSec = section(1, vec([funcType(opts.params, opts.results), funcType([], [])]));
  const importSec = section(
    2,
    vec([[...str(opts.importMod ?? WASI_PREVIEW1_MODULE), ...str(opts.importName), 0x00, 0]]),
  );
  const funcSec = section(3, [...uleb(1), 1]);
  const memSec = section(
    5,
    vec([memLimits(is64, opts.memMin ?? 1, opts.memMax === undefined ? 2 : opts.memMax, opts.shared === true)]),
  );
  const expSec = section(7, vec([[...str("memory"), 0x02, 0], [...str("_start"), 0x00, 1]]));
  const body = [0x00, ...opts.bodyInsns, 0x0b];
  const codeSec = section(10, vec([[...uleb(body.length), ...body]]));
  const sections: number[][] = [typeSec, importSec, funcSec, memSec, expSec, codeSec];
  if (opts.dataSegs !== undefined && opts.dataSegs.length > 0) {
    sections.push(section(11, vec(opts.dataSegs)));
  }
  return buildWasm(sections);
}

test("WASI opt-in grants (fs-write and poll) plumb through validate, verify-leaf, cache exclusion, and CLI", () => {
  // All 8 opt-in WASI functions fail without grant, fail with wrong grant, and pass with matching grant.
  for (const opt of WASI_OPTIN_ALLOWLIST) {
    const imp: WasmImport = {
      module: WASI_PREVIEW1_MODULE,
      name: opt.name,
      desc: { kind: "func", typeIndex: 0 },
    };
    const ft: WasmFuncType = { params: opt.params, results: opt.results };
    const wrongGrant: WasiCapabilityGrant = opt.grant === "fs-write" ? "poll" : "fs-write";

    for (const profile of [WASM32_WASI_PROFILE, WASM64_WASI_PROFILE]) {
      const noGrant = validateWasmImportForProfile(imp, ft, profile);
      assert.equal(noGrant.ok, false, `${profile.id} ${opt.name} without grant`);
      if (!noGrant.ok) assert.equal(noGrant.code, "import-not-allowed");

      const wrong = validateWasmImportForProfile(imp, ft, profile, undefined, false, [wrongGrant]);
      assert.equal(wrong.ok, false, `${profile.id} ${opt.name} with wrong grant`);
      if (!wrong.ok) assert.equal(wrong.code, "import-not-allowed");

      const ok = validateWasmImportForProfile(imp, ft, profile, undefined, false, [opt.grant]);
      assert.equal(ok.ok, true, `${profile.id} ${opt.name} with ${opt.grant}`);

      // Signature mismatch still fails closed even when granted.
      const badSig = validateWasmImportForProfile(
        imp,
        { params: ["i32"], results: [] },
        profile,
        undefined,
        false,
        [opt.grant],
      );
      assert.equal(badSig.ok, false);
      if (!badSig.ok) assert.equal(badSig.code, "import-signature-mismatch");
    }
  }

  // Permanently excluded WASI functions remain refused even with every opt-in grant active.
  const allGrants: readonly WasiCapabilityGrant[] = ["fs-write", "poll"];
  for (const forbidden of ["sock_accept", "proc_raise", "path_symlink", "fd_pwrite"]) {
    const res = checkWasiImport(
      WASI_PREVIEW1_MODULE,
      forbidden,
      { params: ["i32"], results: ["i32"] },
      allGrants,
    );
    assert.equal(res.ok, false, `${forbidden} must stay refused`);
    if (!res.ok) assert.equal(res.code, "import-not-allowed");
  }

  // Module importing path_create_directory(4, 0, 4) -> i32
  const mkdirMod32 = makeWasiCallModule({
    importName: "path_create_directory",
    params: [I32, I32, I32],
    results: [I32],
    bodyInsns: [0x41, 0x04, 0x41, 0x00, 0x41, 0x04, 0x10, 0x00, 0x1a],
  });

  // Without grant: validate and verify fail closed.
  const vNoGrant = validateWasmModuleBytes(mkdirMod32, { profile: WASM32_WASI_PROFILE });
  assert.equal(vNoGrant.ok, false);
  assert.equal(vNoGrant.code, "import-not-allowed");

  const lfNoGrant = verifyWasmModuleLeaf(mkdirMod32, { profile: WASM32_WASI_PROFILE });
  assert.equal(lfNoGrant.ok, false);
  assert.equal(lfNoGrant.code, "import-not-allowed");

  // With fs-write grant: validate and verify pass, and sub-regions are checked.
  const vFsWrite = validateWasmModuleBytes(mkdirMod32, {
    profile: WASM32_WASI_PROFILE,
    wasiGrants: ["fs-write"],
  });
  assert.equal(vFsWrite.ok, true, vFsWrite.message);

  const lfFsWrite = verifyWasmModuleLeaf(mkdirMod32, {
    profile: WASM32_WASI_PROFILE,
    wasiGrants: ["fs-write"],
    memorySubRegions: [{ name: "ro_paths", base: 0, size: 64, access: "read" }],
  });
  assert.equal(lfFsWrite.ok, true, lfFsWrite.message);
  assert.deepEqual(lfFsWrite.wasiGrants, ["fs-write"]);

  // Negative sub-region: path_create_directory reading outside declared sub-region fails closed.
  const lfFsWriteOob = verifyWasmModuleLeaf(mkdirMod32, {
    profile: WASM32_WASI_PROFILE,
    wasiGrants: ["fs-write"],
    memorySubRegions: [{ name: "other", base: 1024, size: 64, access: "read" }],
  });
  assert.equal(lfFsWriteOob.ok, false);
  assert.equal(lfFsWriteOob.code, "memory-region-violation");

  // poll_oneoff(in=0, out=64, nsubs=1, nevents=128) -> i32
  const pollMod32 = makeWasiCallModule({
    importName: "poll_oneoff",
    params: [I32, I32, I32, I32],
    results: [I32],
    bodyInsns: [0x41, 0x00, 0x41, 0xc0, 0x00, 0x41, 0x01, 0x41, 0x80, 0x01, 0x10, 0x00, 0x1a],
  });
  assert.equal(
    verifyWasmModuleLeaf(pollMod32, { profile: WASM32_WASI_PROFILE }).ok,
    false,
  );
  const pollOk = verifyWasmModuleLeaf(pollMod32, {
    profile: WASM32_WASI_PROFILE,
    wasiGrants: ["poll"],
    memorySubRegions: [
      { name: "subs", base: 0, size: 64, access: "read" },
      { name: "events", base: 64, size: 128, access: "read_write" },
    ],
  });
  assert.equal(pollOk.ok, true, pollOk.message);
  assert.deepEqual(pollOk.wasiGrants, ["poll"]);

  // Negative: poll_oneoff writing events into a read-only sub-region fails closed.
  const pollRoFail = verifyWasmModuleLeaf(pollMod32, {
    profile: WASM32_WASI_PROFILE,
    wasiGrants: ["poll"],
    memorySubRegions: [{ name: "all_ro", base: 0, size: 256, access: "read" }],
  });
  assert.equal(pollRoFail.ok, false);
  assert.equal(pollRoFail.code, "memory-region-violation");

  // Negative: wasiGrants on non-WASI or unprofiled calls fail closed with wasi-grant-disallowed.
  for (const badProfile of [WASM32_LEAF_PROFILE, WASM32_BROWSER_PROFILE, WASM64_BROWSER_PROFILE]) {
    const vBad = validateWasmModuleBytes(mkdirMod32, { profile: badProfile, wasiGrants: ["fs-write"] });
    assert.equal(vBad.ok, false);
    assert.equal(vBad.code, "wasi-grant-disallowed");

    const lfBad = verifyWasmModuleLeaf(mkdirMod32, { profile: badProfile, wasiGrants: ["fs-write"] });
    assert.equal(lfBad.ok, false);
    assert.equal(lfBad.code, "wasi-grant-disallowed");
  }
  const vUnprofiled = validateWasmModuleBytes(mkdirMod32, { wasiGrants: ["fs-write"] });
  assert.equal(vUnprofiled.ok, false);
  assert.equal(vUnprofiled.code, "wasi-grant-disallowed");

  // Cache exclusion: non-empty wasiGrants must bypass wasm-mod-v1 cache fail-closed.
  const dir = mkdtempSync(join(tmpdir(), "zl-wasi-grants-"));
  try {
    const cap = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir: join(dir, "cache"),
      keyPathOverride: join(dir, "cache-key"),
      fingerprintOverride: "sha256:test-wasi-grants-fp",
      platform: "linux",
      env: { ZERO_NO_CACHE: "0" },
    });
    assert.notEqual(cap, null);
    const cacheKeyWithoutGrant = buildWasmModuleCacheKey(
      cap!,
      WASM32_WASI_PROFILE,
      "0".repeat(64),
      { profile: WASM32_WASI_PROFILE },
      EMPTY_WASM_FEATURES,
    );
    assert.notEqual(cacheKeyWithoutGrant, null);
    const cacheKeyWithGrant = buildWasmModuleCacheKey(
      cap!,
      WASM32_WASI_PROFILE,
      "0".repeat(64),
      { profile: WASM32_WASI_PROFILE, wasiGrants: ["fs-write"] },
      EMPTY_WASM_FEATURES,
    );
    assert.equal(cacheKeyWithGrant, null);

    // CLI parity: validate-wasm and verify-wasm-leaf (unscoped + --scope).
    const modPath = join(dir, "mkdir.wasm");
    writeFileSync(modPath, Uint8Array.from(mkdirMod32));

    const cliValNoGrant = runCli(["validate-wasm", "--wasm", modPath, "--target", "wasm32-wasi"]);
    assert.equal(cliValNoGrant.status, 1);
    assert.equal((JSON.parse(cliValNoGrant.stdout) as { code: string }).code, "import-not-allowed");

    const cliValGrant = runCli([
      "validate-wasm",
      "--wasm",
      modPath,
      "--target",
      "wasm32-wasi",
      "--wasi-grant",
      "fs-write",
    ]);
    assert.equal(cliValGrant.status, 0, cliValGrant.stderr + cliValGrant.stdout);
    assert.equal((JSON.parse(cliValGrant.stdout) as { ok: boolean }).ok, true);

    const cliVerGrant = runCli([
      "verify-wasm-leaf",
      "--wasm",
      modPath,
      "--target",
      "wasm32-wasi",
      "--wasi-grant",
      "fs-write",
    ]);
    assert.equal(cliVerGrant.status, 0, cliVerGrant.stderr + cliVerGrant.stdout);
    const verJson = JSON.parse(cliVerGrant.stdout) as { ok: boolean; wasiGrants?: string[] };
    assert.equal(verJson.ok, true);
    assert.deepEqual(verJson.wasiGrants, ["fs-write"]);

    const cliScopedVer = runCli([
      "verify-wasm-leaf",
      "--wasm",
      modPath,
      "--target",
      "wasm32-wasi",
      "--wasi-grant",
      "fs-write",
      "--scope",
      "_start",
    ]);
    assert.equal(cliScopedVer.status, 0, cliScopedVer.stderr + cliScopedVer.stdout);
    const scopedJson = JSON.parse(cliScopedVer.stdout) as { ok: boolean; wasiGrants?: string[] };
    assert.equal(scopedJson.ok, true);
    assert.deepEqual(scopedJson.wasiGrants, ["fs-write"]);

    // Negative CLI: unknown --wasi-grant exits 2 (usage error).
    const cliBadGrant = runCli([
      "verify-wasm-leaf",
      "--wasm",
      modPath,
      "--target",
      "wasm32-wasi",
      "--wasi-grant",
      "net",
    ]);
    assert.equal(cliBadGrant.status, 2);

    // Negative CLI: --wasi-grant on wasm32-browser fails closed with wasi-grant-disallowed.
    const cliBrowserGrant = runCli([
      "validate-wasm",
      "--wasm",
      modPath,
      "--target",
      "wasm32-browser",
      "--wasi-grant",
      "fs-write",
    ]);
    assert.equal(cliBrowserGrant.status, 1);
    assert.equal((JSON.parse(cliBrowserGrant.stdout) as { code: string }).code, "wasi-grant-disallowed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("read-only WASI preview1 ops (fd_pread, fd_tell, clock_res_get, sched_yield) verify and execute safely", () => {
  // 1. Static validation + verification of all 4 new read-only ops without any grant.
  const clockResMod = makeWasiCallModule({
    importName: "clock_res_get",
    params: [I32, I32],
    results: [I32],
    bodyInsns: [0x41, 0x01, 0x41, 0x00, 0x10, 0x00, 0x1a],
  });
  const tellMod = makeWasiCallModule({
    importName: "fd_tell",
    params: [I32, I32],
    results: [I32],
    bodyInsns: [0x41, 0x03, 0x41, 0x00, 0x10, 0x00, 0x1a],
  });
  const preadMod = makeWasiCallModule({
    memMin: 1,
    memMax: 1,
    importName: "fd_pread",
    params: [I32, I32, I32, I64, I32],
    results: [I32],
    // fd_pread(fd=3, iovs=0, iovs_len=1, offset=2, nread=16)
    bodyInsns: [0x41, 0x03, 0x41, 0x00, 0x41, 0x01, 0x42, 0x02, 0x41, 0x10, 0x10, 0x00, 0x1a],
  });
  const yieldMod = makeWasiCallModule({
    importName: "sched_yield",
    params: [],
    results: [I32],
    bodyInsns: [0x10, 0x00, 0x1a],
  });

  for (const mod of [clockResMod, tellMod, preadMod, yieldMod]) {
    const v = validateWasmModuleBytes(mod, { profile: WASM32_WASI_PROFILE });
    assert.equal(v.ok, true, v.message);
    const lf = verifyWasmModuleLeaf(mod, {
      profile: WASM32_WASI_PROFILE,
      memorySubRegions: [{ name: "rw", base: 0, size: 65536, access: "read_write" }],
    });
    assert.equal(lf.ok, true, lf.message);
  }

  // sched_yield does not write linear memory; clock_res_get/fd_tell/fd_pread reject read-only sub-regions.
  const yieldRo = verifyWasmModuleLeaf(yieldMod, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: [{ name: "ro", base: 0, size: 65536, access: "read" }],
  });
  assert.equal(yieldRo.ok, true, yieldRo.message);
  assert.equal(yieldRo.facts?.writesMemory, false);

  for (const mod of [clockResMod, tellMod, preadMod]) {
    const roFail = verifyWasmModuleLeaf(mod, {
      profile: WASM32_WASI_PROFILE,
      memorySubRegions: [{ name: "ro", base: 0, size: 65536, access: "read" }],
    });
    assert.equal(roFail.ok, false);
    assert.equal(roFail.code, "memory-region-violation");
  }

  // Negative: signature mismatches on each new baseline read-only op fail closed.
  assert.equal(
    checkWasiImport(WASI_PREVIEW1_MODULE, "fd_pread", { params: ["i32", "i32", "i32", "i32", "i32"], results: ["i32"] }).ok,
    false,
  );
  assert.equal(
    checkWasiImport(WASI_PREVIEW1_MODULE, "fd_tell", { params: ["i32"], results: ["i32"] }).ok,
    false,
  );
  assert.equal(
    checkWasiImport(WASI_PREVIEW1_MODULE, "clock_res_get", { params: ["i32", "i64", "i32"], results: ["i32"] }).ok,
    false,
  );
  assert.equal(
    checkWasiImport(WASI_PREVIEW1_MODULE, "sched_yield", { params: ["i32"], results: ["i32"] }).ok,
    false,
  );

  // 2. Runtime WasiPreview1Host behavior for clock_res_get, fd_pread, fd_tell, sched_yield.
  const fixDir = mkdtempSync(join(tmpdir(), "zl-wasi-ro-fix-"));
  try {
    mkdirSync(fixDir, { recursive: true });
    writeFileSync(join(fixDir, "data.txt"), "abcdefghij", "utf8");
    const host = new WasiPreview1Host({ fixtureDir: fixDir, clockStartNs: 1000000n });
    try {
      const mem = new Uint8Array(4096);
      const clockRes = host.makeHostFunc("clock_res_get");
      const pathOpen = host.makeHostFunc("path_open");
      const fdPread = host.makeHostFunc("fd_pread");
      const fdTell = host.makeHostFunc("fd_tell");
      const fdSeek = host.makeHostFunc("fd_seek");
      const schedYield = host.makeHostFunc("sched_yield");
      assert.ok(clockRes && pathOpen && fdPread && fdTell && fdSeek && schedYield);

      // clock_res_get: clock 1 -> 1000n, invalid clock 9 -> EINVAL (28), OOB -> EFAULT (21).
      const crOk = clockRes.call([i32Val(1), i32Val(0)], mem);
      assert.equal(crOk.ok, true);
      if (crOk.ok) assert.equal(crOk.values[0]!.a, 0);
      assert.equal(new DataView(mem.buffer).getBigUint64(0, true), 1000n);

      const crBadClock = clockRes.call([i32Val(9), i32Val(0)], mem);
      assert.equal(crBadClock.ok, true);
      if (crBadClock.ok) assert.equal(crBadClock.values[0]!.a, 28); // EINVAL

      const crOob = clockRes.call([i32Val(1), i32Val(4092)], mem);
      assert.equal(crOob.ok, true);
      if (crOob.ok) assert.equal(crOob.values[0]!.a, 21); // EFAULT

      // sched_yield succeeds without allowTraceRuntimeImports.
      const syOk = schedYield.call([], mem);
      assert.equal(syOk.ok, true);
      if (syOk.ok) assert.equal(syOk.values[0]!.a, 0);

      // Open /fixture/data.txt via fd 3.
      const nameBytes = Buffer.from("data.txt", "utf8");
      mem.set(nameBytes, 64);
      const openRes = pathOpen.call(
        [
          i32Val(3),
          i32Val(0),
          i32Val(64),
          i32Val(nameBytes.length),
          i32Val(0),
          i64Val(0x26, 0), // READ | SEEK | TELL
          i64Val(0, 0),
          i32Val(0),
          i32Val(128),
        ],
        mem,
      );
      assert.equal(openRes.ok, true);
      if (openRes.ok) assert.equal(openRes.values[0]!.a, 0);
      const openedFd = new DataView(mem.buffer).getUint32(128, true);

      // Seek to offset 2, verify fd_tell returns 2.
      const seekRes = fdSeek.call([i32Val(openedFd), i64Val(2, 0), i32Val(0), i32Val(136)], mem);
      assert.equal(seekRes.ok, true);
      const tellRes = fdTell.call([i32Val(openedFd), i32Val(144)], mem);
      assert.equal(tellRes.ok, true);
      if (tellRes.ok) assert.equal(tellRes.values[0]!.a, 0);
      assert.equal(new DataView(mem.buffer).getBigUint64(144, true), 2n);

      // fd_pread 4 bytes at offset 5 ("fghi") -> does NOT change file offset (stays 2!).
      const dv = new DataView(mem.buffer);
      dv.setUint32(256, 300, true); // iov.buf = 300
      dv.setUint32(260, 4, true); // iov.buf_len = 4
      const preadRes = fdPread.call([i32Val(openedFd), i32Val(256), i32Val(1), i64Val(5, 0), i32Val(280)], mem);
      assert.equal(preadRes.ok, true);
      if (preadRes.ok) assert.equal(preadRes.values[0]!.a, 0);
      assert.equal(dv.getUint32(280, true), 4);
      assert.equal(Buffer.from(mem.subarray(300, 304)).toString("utf8"), "fghi");

      // fd_tell still reports 2 after fd_pread.
      const tellAfter = fdTell.call([i32Val(openedFd), i32Val(144)], mem);
      assert.equal(tellAfter.ok, true);
      assert.equal(dv.getBigUint64(144, true), 2n);

      // fd_pread past EOF returns 0 bytes read and ESUCCESS.
      const preadEof = fdPread.call([i32Val(openedFd), i32Val(256), i32Val(1), i64Val(100, 0), i32Val(280)], mem);
      assert.equal(preadEof.ok, true);
      if (preadEof.ok) assert.equal(preadEof.values[0]!.a, 0);
      assert.equal(dv.getUint32(280, true), 0);

      // Negative runtime checks: stdio ESPIPE (70), invalid fd EBADF (8), OOB iovec EFAULT (21).
      const tellStdin = fdTell.call([i32Val(0), i32Val(144)], mem);
      assert.equal(tellStdin.ok && tellStdin.values[0]!.a, 70);
      const tellBadFd = fdTell.call([i32Val(99), i32Val(144)], mem);
      assert.equal(tellBadFd.ok && tellBadFd.values[0]!.a, 8);
      const preadStdin = fdPread.call([i32Val(0), i32Val(256), i32Val(1), i64Val(0, 0), i32Val(280)], mem);
      assert.equal(preadStdin.ok && preadStdin.values[0]!.a, 70);
      dv.setUint32(256, 4094, true); // OOB buf
      const preadOob = fdPread.call([i32Val(openedFd), i32Val(256), i32Val(1), i64Val(0, 0), i32Val(280)], mem);
      assert.equal(preadOob.ok && preadOob.values[0]!.a, 21);
    } finally {
      host.closeAll();
    }
  } finally {
    rmSync(fixDir, { recursive: true, force: true });
  }
});

test("wasm64-wasi target and zerolang-wasm64-wasi-v1 profile validate, verify, trace, and fail closed on negatives", () => {
  assert.equal(WASM64_WASI_TARGET.id, "wasm64-wasi");
  assert.equal(WASM64_WASI_TARGET.arch, "wasm64");
  assert.equal(WASM64_WASI_TARGET.defaultAbi, "zerolang-wasm64-wasi-v1");
  assert.equal(WASM64_WASI_PROFILE.memory.addressType, "i64");
  assert.equal(WASM64_WASI_PROFILE.memory.maxPages, WASM64_WASI_MAX_MEMORY_PAGES);

  // Built-in wasm64-wasi template validates, verifies, and traces cleanly.
  const tpl = findWasmTemplate("wasm64-wasi");
  assert.notEqual(tpl, null);
  const mat = materializeWasmTemplate(tpl!);
  assert.equal(mat.ok, true);
  if (mat.ok) {
    assert.equal(validateWasmModuleBytes(mat.bytes, { profile: WASM64_WASI_PROFILE }).ok, true);
    assert.equal(verifyWasmModuleLeaf(mat.bytes, { profile: WASM64_WASI_PROFILE }).ok, true);
    const tr = traceWasmModule(Uint8Array.from(mat.bytes), { exportName: "_start" });
    assert.equal(tr.ok, true, tr.detail ?? tr.code);
  }

  // Hand-authored Memory64 WASI module: writes "ok\n" via i64.store + fd_write(1, 0, 1, 32) and proc_exit(0).
  const typeSec = section(
    1,
    vec([
      funcType([I32, I32, I32, I32], [I32]), // fd_write
      funcType([I32], []), // proc_exit
      funcType([], []), // _start
    ]),
  );
  const importSec = section(
    2,
    vec([
      [...str(WASI_PREVIEW1_MODULE), ...str("fd_write"), 0x00, 0],
      [...str(WASI_PREVIEW1_MODULE), ...str("proc_exit"), 0x00, 1],
    ]),
  );
  const funcSec = section(3, [...uleb(1), 2]);
  const memSec = section(5, vec([memLimits(true, 1, 1)]));
  const expSec = section(7, vec([[...str("memory"), 0x02, 0], [...str("_start"), 0x00, 2]]));
  // i64 address 0x00 -> store iovec { ptr=16, len=3 } using i64.const + i32.store;
  // i64 address 0x10 -> store "ok\n" (0x000a6b6f); call fd_write(1, 0, 1, 32); call proc_exit(0).
  const body = [
    0x00,
    // mem[0] = 16 (iov.buf)
    0x42, 0x00, 0x41, 0x10, 0x36, 0x02, 0x00,
    // mem[4] = 3 (iov.buf_len)
    0x42, 0x04, 0x41, 0x03, 0x36, 0x02, 0x00,
    // mem[16] = 'o' (111 -> sleb 0xef 0x00), mem[17] = 'k' (107 -> sleb 0xeb 0x00), mem[18] = '\n' (0x0a)
    0x42, 0x10, 0x41, 0xef, 0x00, 0x3a, 0x00, 0x00,
    0x42, 0x11, 0x41, 0xeb, 0x00, 0x3a, 0x00, 0x00,
    0x42, 0x12, 0x41, 0x0a, 0x3a, 0x00, 0x00,
    // fd_write(1, 0, 1, 32)
    0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x20, 0x10, 0x00, 0x1a,
    // proc_exit(0)
    0x41, 0x00, 0x10, 0x01,
    0x0b,
  ];
  const codeSec = section(10, vec([[...uleb(body.length), ...body]]));
  const wasm64WasiMod = buildWasm([typeSec, importSec, funcSec, memSec, expSec, codeSec]);

  const v64 = validateWasmModuleBytes(wasm64WasiMod, { profile: WASM64_WASI_PROFILE });
  assert.equal(v64.ok, true, v64.message);

  const lf64 = verifyWasmModuleLeaf(wasm64WasiMod, {
    profile: WASM64_WASI_PROFILE,
    memorySubRegions: [{ name: "io", base: 0, size: 65536, access: "read_write" }],
  });
  assert.equal(lf64.ok, true, lf64.message);

  const tr64 = traceWasmModule(Uint8Array.from(wasm64WasiMod), { exportName: "_start" });
  assert.equal(tr64.ok, true, tr64.detail ?? tr64.code);
  assert.equal(tr64.wasi?.exited, true);
  assert.equal(tr64.wasi?.exitCode, 0);
  assert.equal(Buffer.from(tr64.wasi?.stdoutHex ?? "", "hex").toString("utf8"), "ok\n");

  // Negative 1: 32-bit memory under wasm64-wasi fails with memory-address-type-mismatch.
  const mod32Mem = makeWasiCallModule({
    is64: false,
    importName: "sched_yield",
    params: [],
    results: [I32],
    bodyInsns: [0x10, 0x00, 0x1a],
  });
  const neg32 = validateWasmModuleBytes(mod32Mem, { profile: WASM64_WASI_PROFILE });
  assert.equal(neg32.ok, false);
  assert.equal(neg32.code, "memory-address-type-mismatch");

  // Negative 2: Memory64 under wasm32-wasi fails with wasm-invalid-limits.
  const neg64On32 = validateWasmModuleBytes(wasm64WasiMod, { profile: WASM32_WASI_PROFILE });
  assert.equal(neg64On32.ok, false);
  assert.equal(neg64On32.code, "wasm-invalid-limits");

  // Negative 3: Unbounded Memory64 under wasm64-wasi fails with memory-unbounded.
  const modUnbounded64 = makeWasiCallModule({
    is64: true,
    memMin: 1,
    memMax: null,
    importName: "sched_yield",
    params: [],
    results: [I32],
    bodyInsns: [0x10, 0x00, 0x1a],
  });
  const negUnb = validateWasmModuleBytes(modUnbounded64, { profile: WASM64_WASI_PROFILE });
  assert.equal(negUnb.ok, false);
  assert.equal(negUnb.code, "memory-unbounded");

  // Negative 4: Memory64 exceeding 65,536 pages under wasm64-wasi fails with memory-limit-exceeded.
  const modTooBig64 = makeWasiCallModule({
    is64: true,
    memMin: 1,
    memMax: WASM64_WASI_MAX_MEMORY_PAGES + 1,
    importName: "sched_yield",
    params: [],
    results: [I32],
    bodyInsns: [0x10, 0x00, 0x1a],
  });
  const negBig = validateWasmModuleBytes(modTooBig64, { profile: WASM64_WASI_PROFILE });
  assert.equal(negBig.ok, false);
  assert.equal(negBig.code, "memory-limit-exceeded");

  // Negative 5: Non-WASI import under wasm64-wasi fails with import-not-allowed.
  const modNonWasi64 = makeWasiCallModule({
    is64: true,
    importMod: "env",
    importName: "host_fn",
    params: [],
    results: [I32],
    bodyInsns: [0x10, 0x00, 0x1a],
  });
  const negNonWasi = validateWasmModuleBytes(modNonWasi64, { profile: WASM64_WASI_PROFILE });
  assert.equal(negNonWasi.ok, false);
  assert.equal(negNonWasi.code, "import-not-allowed");

  // Negative 6: Non-standard i64-pointer fd_write signature fails closed with import-signature-mismatch.
  const modBadSig64 = makeWasiCallModule({
    is64: true,
    importName: "fd_write",
    params: [I32, I64, I64, I64],
    results: [I32],
    bodyInsns: [0x41, 0x01, 0x42, 0x00, 0x42, 0x01, 0x42, 0x20, 0x10, 0x00, 0x1a],
  });
  const negSig = validateWasmModuleBytes(modBadSig64, { profile: WASM64_WASI_PROFILE });
  assert.equal(negSig.ok, false);
  assert.equal(negSig.code, "import-signature-mismatch");

  // CLI check for wasm64-wasi.
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm64-wasi-"));
  try {
    const p = join(dir, "m64.wasm");
    writeFileSync(p, Uint8Array.from(wasm64WasiMod));
    const rVal = runCli(["validate-wasm", "--wasm", p, "--target", "wasm64-wasi"]);
    assert.equal(rVal.status, 0, rVal.stderr + rVal.stdout);
    const rVer = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm64-wasi"]);
    assert.equal(rVer.status, 0, rVer.stderr + rVer.stdout);
    const rTr = runCli(["trace", "--wasm", p, "--invoke", "_start"]);
    assert.equal(rTr.status, 0, rTr.stderr + rTr.stdout);
    const tj = JSON.parse(rTr.stdout) as { ok: boolean; wasi?: { stdoutHex: string; exitCode: number } };
    assert.equal(tj.ok, true);
    assert.equal(tj.wasi?.exitCode, 0);
    assert.equal(Buffer.from(tj.wasi?.stdoutHex ?? "", "hex").toString("utf8"), "ok\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wrapBoundedBrowserHostCallback passes opaque externref safely while keeping memory isolation and type safety", () => {
  const manifestJson = JSON.stringify({
    schema: BROWSER_HOST_IMPORTS_SCHEMA,
    imports: [
      {
        module: "dom",
        name: "update_handle",
        params: ["externref", "i32", "i32"],
        results: ["externref"],
        memory_effect: "read_declared",
        global_effect: "none",
        table_effect: "none",
        reentry: "none",
        declared_spans: [{ ptr_param: 1, len_param: 2, access: "read" }],
      },
    ],
  });
  const parsed = parseBrowserHostImportsJson(manifestJson, false);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const spec = parsed.imports[0]!;

  // Browser module importing dom.update_handle(externref, i32, i32) -> externref
  // and exporting pass_handle(h: externref) -> externref calling dom.update_handle(h, 0, 4).
  const typeSec = section(
    1,
    vec([funcType([EXTERNREF, I32, I32], [EXTERNREF]), funcType([EXTERNREF], [EXTERNREF])]),
  );
  const importSec = section(2, vec([[...str("dom"), ...str("update_handle"), 0x00, 0]]));
  const funcSec = section(3, [...uleb(1), 1]);
  const memSec = section(5, vec([memLimits(false, 1, 1)]));
  const expSec = section(
    7,
    vec([[...str("memory"), 0x02, 0], [...str("pass_handle"), 0x00, 1]]),
  );
  const body = [0x00, 0x20, 0x00, 0x41, 0x00, 0x41, 0x04, 0x10, 0x00, 0x0b];
  const codeSec = section(10, vec([[...uleb(body.length), ...body]]));
  const dataSec = section(11, vec([[0x00, 0x41, 0x00, 0x0b, 4, 0xde, 0xad, 0xbe, 0xef]]));
  const browserMod = buildWasm([typeSec, importSec, funcSec, memSec, expSec, codeSec, dataSec]);

  // Static validation and verification pass with attested hostImports.
  const vRes = validateWasmModuleBytes(browserMod, {
    profile: WASM32_BROWSER_PROFILE,
    hostImports: parsed.imports,
  });
  assert.equal(vRes.ok, true, vRes.message);

  const lfRes = verifyWasmModuleLeaf(browserMod, {
    profile: WASM32_BROWSER_PROFILE,
    hostImports: parsed.imports,
  });
  assert.equal(lfRes.ok, true, lfRes.message);

  // Runtime execution through interpreter + wrapBoundedBrowserHostCallback.
  let seenBytes: number[] = [];
  let seenHandle: { b: number; a: number } | null = null;
  const wrapped = wrapBoundedBrowserHostCallback(spec, (args, spans) => {
    seenHandle = { b: args[0]!.b, a: args[0]!.a };
    seenBytes = Array.from(spans[0]!.bytes);
    // Return a new opaque handle (or null if input was null).
    return {
      ok: true,
      values: [args[0]!.b === 0 ? externRefVal(null) : externRefVal((args[0]!.a + 100) >>> 0)],
    };
  });
  assert.notEqual(wrapped, null);
  assert.deepEqual(wrapped!.params, [VAL_EXTERNREF, VAL_I32, VAL_I32]);
  assert.deepEqual(wrapped!.results, [VAL_EXTERNREF]);

  const dec = decodeInterpModule(Uint8Array.from(browserMod));
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const imports: ImportEntry[] = [
    {
      module: "dom",
      name: "update_handle",
      kind: "func",
      func: wrapped!,
      memory: null,
      global: null,
      table: null,
    },
  ];
  const instRes = instantiateModule(dec.module, { imports, limits: DEFAULT_LIMITS, hooks: null });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;

  // Non-null opaque externref round-trip.
  const runNonNull = callExport(instRes.instance, "pass_handle", [externRefVal(42)]);
  assert.equal(runNonNull.status, "returned");
  assert.deepEqual(seenHandle, { b: 1, a: 42 });
  assert.deepEqual(seenBytes, [0xde, 0xad, 0xbe, 0xef]);
  if (runNonNull.status === "returned") {
    assert.equal(runNonNull.values[0]!.tag, VAL_EXTERNREF);
    assert.equal(runNonNull.values[0]!.b, 1);
    assert.equal(runNonNull.values[0]!.a, 142);
  }

  // Null opaque externref round-trip.
  const runNull = callExport(instRes.instance, "pass_handle", [externRefVal(null)]);
  assert.equal(runNull.status, "returned");
  assert.deepEqual(seenHandle, { b: 0, a: 0 });
  if (runNull.status === "returned") {
    assert.equal(runNull.values[0]!.tag, VAL_EXTERNREF);
    assert.equal(runNull.values[0]!.b, 0);
    assert.equal(runNull.values[0]!.a, 0);
  }

  // Negative 1: declared_spans referencing an externref param is refused by parser.
  const badSpanJson = JSON.stringify({
    schema: BROWSER_HOST_IMPORTS_SCHEMA,
    imports: [
      {
        module: "dom",
        name: "bad",
        params: ["externref", "i32"],
        results: [],
        memory_effect: "read_declared",
        global_effect: "none",
        table_effect: "none",
        reentry: "none",
        declared_spans: [{ ptr_param: 0, len_param: 1, access: "read" }],
      },
    ],
  });
  const badSpanParsed = parseBrowserHostImportsJson(badSpanJson, false);
  assert.equal(badSpanParsed.ok, false);
  if (!badSpanParsed.ok) assert.equal(badSpanParsed.code, "host-imports-invalid");

  // Negative 2: manually constructed spec with externref in declaredSpans is rejected by wrapBoundedBrowserHostCallback.
  const manualBadSpec: BrowserHostImportSpec = {
    module: "dom",
    name: "bad",
    params: ["externref", "i32"],
    results: [],
    memoryEffect: "read_declared",
    globalEffect: "none",
    tableEffect: "none",
    reentry: "none",
    declaredSpans: [{ ptrParam: 0, lenParam: 1, access: "read" }],
  };
  assert.equal(
    wrapBoundedBrowserHostCallback(manualBadSpec, () => ({ ok: true, values: [] })),
    null,
  );

  // Negative 3: funcref remains unsupported by wrapBoundedBrowserHostCallback.
  const funcRefSpec: BrowserHostImportSpec = {
    module: "dom",
    name: "bad_funcref",
    params: ["funcref"],
    results: [],
    memoryEffect: "none",
    globalEffect: "none",
    tableEffect: "none",
    reentry: "none",
    declaredSpans: [],
  };
  assert.equal(
    wrapBoundedBrowserHostCallback(funcRefSpec, () => ({ ok: true, values: [] })),
    null,
  );

  // Negative 4: malformed externref return (b=2) traps fail-closed.
  const badReturnWrapped = wrapBoundedBrowserHostCallback(spec, () => ({
    ok: true,
    values: [{ tag: VAL_EXTERNREF, a: 1, b: 2, c: 0, d: 0 }],
  }));
  assert.notEqual(badReturnWrapped, null);
  const badRetRes = badReturnWrapped!.call(
    [externRefVal(7), i32Val(0), i32Val(4)],
    new Uint8Array(64),
  );
  assert.equal(badRetRes.ok, false);
  if (!badRetRes.ok) assert.equal(badRetRes.trap, "host-trap");

  // Negative 5: attempting to dereference an externref as linear memory fails closed in verifier.
  const badDerefTypeSec = section(1, vec([funcType([EXTERNREF], [I32])]));
  const badDerefFuncSec = section(3, [...uleb(1), 0]);
  const badDerefMemSec = section(5, vec([memLimits(false, 1, 1)]));
  const badDerefExpSec = section(7, vec([[...str("bad"), 0x00, 0]]));
  // local.get 0 (externref); i32.load align=2 offset=0; end
  const badDerefBody = [0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0b];
  const badDerefCodeSec = section(10, vec([[...uleb(badDerefBody.length), ...badDerefBody]]));
  const badDerefMod = buildWasm([
    badDerefTypeSec,
    badDerefFuncSec,
    badDerefMemSec,
    badDerefExpSec,
    badDerefCodeSec,
  ]);
  const derefVerify = verifyWasmModuleLeaf(badDerefMod, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(derefVerify.ok, false);
  assert.ok(
    derefVerify.code === "opaque-ref-memory-access" || derefVerify.code === "wasm-type-mismatch",
    `expected opaque-ref refusal, got ${derefVerify.code}`,
  );
});
