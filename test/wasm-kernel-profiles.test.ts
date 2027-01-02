import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_KERNEL_MAX_MEMORY_PAGES,
  WASM32_KERNEL_PROFILE,
  WASM32_KERNEL_THREADS_PROFILE,
  encodePaddedU32Leb,
  resolveEffectiveAllowMemoryGrow,
  runWasmFuzz,
  validateWasmImportForProfile,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
  wasmProfileById,
} from "../src/wasm/index.ts";
import { intersectWasmProfileWithContract, type WasmRoutineContract } from "../src/catalog/wasm-contract.ts";
import { runCli } from "./harness.ts";

function paddedLeb(v: number): number[] {
  const res = encodePaddedU32Leb(v);
  assert.equal(res.ok, true);
  return res.ok ? [...res.bytes] : [];
}

function u32Leb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function section(id: number, payload: readonly number[], padded: boolean = true): number[] {
  const len = padded ? paddedLeb(payload.length) : u32Leb(payload.length);
  return [id, ...len, ...payload];
}

function strBytes(s: string): number[] {
  const bytes: number[] = [s.length];
  for (let i = 0; i < s.length; i++) bytes.push(s.charCodeAt(i));
  return bytes;
}

function buildKernelModule(opts: {
  shared: boolean;
  minPages: number;
  maxPages: number;
  body: readonly number[];
  params?: readonly number[];
  results?: readonly number[];
  padded?: boolean;
  padSlot?: number;
  withStart?: boolean;
  withActiveData?: boolean;
  withMutableGlobal?: boolean;
  withExtraImport?: boolean;
}): Uint8Array {
  const padded = opts.padded ?? true;
  const params = opts.params ?? [0x7f]; // i32
  const results = opts.results ?? [0x7f]; // i32
  const types: number[][] = [
    [0x60, params.length, ...params, results.length, ...results],
  ];
  if (opts.withStart) {
    types.push([0x60, 0, 0]);
  }
  const typeSec = section(1, [types.length, ...types.flat()], padded);

  const imports: number[][] = [
    [
      ...strBytes("env"),
      ...strBytes("memory"),
      0x02,
      opts.shared ? 0x03 : 0x01,
      ...u32Leb(opts.minPages),
      ...u32Leb(opts.maxPages),
    ],
  ];
  if (opts.withExtraImport) {
    imports.push([...strBytes("env"), ...strBytes("log"), 0x00, 0x00]);
  }
  const importSec = section(2, [imports.length, ...imports.flat()], padded);

  const funcTypeIdxs = opts.withStart ? [0, 1] : [0];
  const funcSec = section(3, [funcTypeIdxs.length, ...funcTypeIdxs], padded);

  const globalSec = opts.withMutableGlobal
    ? section(6, [1, 0x7f, 0x01, 0x41, 0x00, 0x0b], padded)
    : [];

  const definedFunc0 = opts.withExtraImport ? 1 : 0;
  const exportSec = section(7, [1, ...strBytes("run"), 0x00, ...u32Leb(definedFunc0)], padded);

  const startSec = opts.withStart ? section(8, [...u32Leb(definedFunc0 + 1)], padded) : [];

  let bodyBytes = [...opts.body];
  if (opts.padSlot !== undefined) {
    assert.ok(bodyBytes.length + 1 <= opts.padSlot);
    const slack = opts.padSlot - bodyBytes.length - 1;
    bodyBytes = [...bodyBytes, ...new Array<number>(slack).fill(0x00), 0x0b];
  } else {
    bodyBytes = [...bodyBytes, 0x0b];
  }
  const encodeBody = (b: readonly number[]): number[] => [
    ...(padded ? paddedLeb(b.length) : u32Leb(b.length)),
    ...b,
  ];
  const bodies: number[][] = [encodeBody(bodyBytes)];
  if (opts.withStart) {
    bodies.push(encodeBody([0x00, 0x0b]));
  }
  const codeSec = section(10, [bodies.length, ...bodies.flat()], padded);

  const dataSec = opts.withActiveData
    ? section(11, [1, 0x00, 0x41, 0x00, 0x0b, 1, 0x42], padded)
    : [];

  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...globalSec,
    ...exportSec,
    ...startSec,
    ...codeSec,
    ...dataSec,
  ]);
}

// Guarded load at p <= 512*65536 - 4 (0x01fffffc): returns mem[p] or 0.
function guardedLoadBody(limitAddr: number): number[] {
  return [
    0x00, // 0 locals
    0x20, 0x00, // local.get 0
    0x41, ...u32Leb(limitAddr), // i32.const limitAddr
    0x4b, // i32.gt_u
    0x04, 0x40, // if
    0x41, 0x00, // i32.const 0
    0x0f, // return
    0x0b, // end
    0x20, 0x00, // local.get 0
    0x28, 0x02, 0x00, // i32.load align=2 offset=0
    0x0f, // return
  ];
}

test("kernel profiles accept large unshared/shared env.memory imports and preserve single-byte sibling diff", () => {
  assert.equal(WASM32_KERNEL_MAX_MEMORY_PAGES, 65536);
  assert.equal(wasmProfileById("zerolang-wasm32-kernel-v1"), WASM32_KERNEL_PROFILE);
  assert.equal(wasmProfileById("zerolang-wasm32-kernel-threads-v1"), WASM32_KERNEL_THREADS_PROFILE);

  const pages = 512; // 32 MiB > 16 MiB browser ceiling
  const limitAddr = pages * 65536 - 4;
  const unshared = buildKernelModule({
    shared: false,
    minPages: pages,
    maxPages: pages,
    body: guardedLoadBody(limitAddr),
    padSlot: 128,
  });
  const shared = buildKernelModule({
    shared: true,
    minPages: pages,
    maxPages: pages,
    body: guardedLoadBody(limitAddr),
    padSlot: 128,
  });

  // Exact single-byte diff across the entire module (0x01 vs 0x03).
  assert.equal(unshared.length, shared.length);
  const diffs: number[] = [];
  for (let i = 0; i < unshared.length; i++) {
    if (unshared[i] !== shared[i]) diffs.push(i);
  }
  assert.equal(diffs.length, 1);
  assert.equal(unshared[diffs[0]!], 0x01);
  assert.equal(shared[diffs[0]!], 0x03);

  const valUn = validateWasmModuleBytes(Array.from(unshared), { profile: WASM32_KERNEL_PROFILE, requirePadded: true });
  assert.equal(valUn.ok, true, valUn.message);
  const verUn = verifyWasmModuleLeaf(Array.from(unshared), { profile: WASM32_KERNEL_PROFILE });
  assert.equal(verUn.ok, true, verUn.message);

  const valSh = validateWasmModuleBytes(Array.from(shared), { profile: WASM32_KERNEL_THREADS_PROFILE, requirePadded: true });
  assert.equal(valSh.ok, true, valSh.message);
  const verSh = verifyWasmModuleLeaf(Array.from(shared), { profile: WASM32_KERNEL_THREADS_PROFILE });
  assert.equal(verSh.ok, true, verSh.message);

  // Strict kernel profiles ALWAYS forbid memory.grow even when allowBoundedMemoryGrow is opted in.
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_KERNEL_PROFILE, true), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_KERNEL_THREADS_PROFILE, true), false);
  const growMod = buildKernelModule({
    shared: false,
    minPages: 1,
    maxPages: 2,
    body: [0x00, 0x41, 0x01, 0x40, 0x00, 0x1a, 0x41, 0x00, 0x0b], // memory.grow(1); drop; return 0
  });
  const growVal = validateWasmModuleBytes(Array.from(growMod), {
    profile: WASM32_KERNEL_PROFILE,
    allowBoundedMemoryGrow: true,
    requirePadded: true,
  });
  assert.equal(growVal.ok, false);
  const growVer = verifyWasmModuleLeaf(Array.from(growMod), {
    profile: WASM32_KERNEL_PROFILE,
    allowBoundedMemoryGrow: true,
  });
  assert.equal(growVer.ok, false);

  // Existing wasm32-browser still refuses env.memory imports unchanged.
  const valLegacy = validateWasmModuleBytes(Array.from(unshared), { profile: WASM32_BROWSER_PROFILE });
  assert.equal(valLegacy.ok, false);
  assert.equal(valLegacy.code, "import-not-allowed");
});

test("4 GiB kernel profiles accept exact 2^32 exclusive-end accesses and refuse 2^32 + 1 overruns", () => {
  const s32Leb = (v: number): number[] => {
    const out: number[] = [];
    let n = v | 0;
    while (true) {
      const b = n & 0x7f;
      n >>= 7;
      if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) {
        out.push(b);
        break;
      }
      out.push(b | 0x80);
    }
    return out;
  };
  // v128.load at p <= 0xfffffff0 (exclusive end 2^32) on 65536-page (4 GiB) memory -> valid!
  const end4gBody = [
    0x00,
    0x20, 0x00,
    0x41, ...s32Leb(0xfffffff0 | 0), // -16 in signed i32 = 0xfffffff0u
    0x4b, // i32.gt_u
    0x04, 0x40,
    0x41, 0x00,
    0x0f,
    0x0b,
    0x20, 0x00,
    0xfd, 0x00, 0x00, 0x00, // v128.load align=0 offset=0
    0xfd, 0x1b, 0x00, // i32x4.extract_lane 0
    0x0f,
  ];
  const valid4gUn = buildKernelModule({ shared: false, minPages: 65536, maxPages: 65536, body: end4gBody });
  const valid4gSh = buildKernelModule({ shared: true, minPages: 65536, maxPages: 65536, body: end4gBody });
  assert.equal(verifyWasmModuleLeaf(Array.from(valid4gUn), { profile: WASM32_KERNEL_PROFILE }).ok, true);
  assert.equal(verifyWasmModuleLeaf(Array.from(valid4gSh), { profile: WASM32_KERNEL_THREADS_PROFILE }).ok, true);

  // One byte past (p <= 0xfffffff1 -> exclusive end 2^32 + 1) -> refused fail-closed!
  const overrun4gBody = [
    0x00,
    0x20, 0x00,
    0x41, ...s32Leb(0xfffffff1 | 0), // -15 in signed i32 = 0xfffffff1u
    0x4b,
    0x04, 0x40,
    0x41, 0x00,
    0x0f,
    0x0b,
    0x20, 0x00,
    0xfd, 0x00, 0x00, 0x00,
    0xfd, 0x1b, 0x00,
    0x0f,
  ];
  const bad4g = buildKernelModule({ shared: false, minPages: 65536, maxPages: 65536, body: overrun4gBody });
  assert.equal(verifyWasmModuleLeaf(Array.from(bad4g), { profile: WASM32_KERNEL_PROFILE }).ok, false);

  // Bulk memory.fill [0xfffffff0, 2^32) accepted; [0xfffffff1, 2^32 + 1) refused.
  const fillOkBody = [
    0x00,
    0x41, ...s32Leb(0xfffffff0 | 0),
    0x41, 0x00,
    0x41, 0x10,
    0xfc, 0x0b, 0x00, // memory.fill 0
    0x41, 0x00,
    0x0f,
  ];
  const fillOk = buildKernelModule({ shared: false, minPages: 65536, maxPages: 65536, body: fillOkBody });
  assert.equal(verifyWasmModuleLeaf(Array.from(fillOk), { profile: WASM32_KERNEL_PROFILE }).ok, true);

  const fillBadBody = [
    0x00,
    0x41, ...s32Leb(0xfffffff1 | 0),
    0x41, 0x00,
    0x41, 0x10,
    0xfc, 0x0b, 0x00,
    0x41, 0x00,
    0x0f,
  ];
  const fillBad = buildKernelModule({ shared: false, minPages: 65536, maxPages: 65536, body: fillBadBody });
  assert.equal(verifyWasmModuleLeaf(Array.from(fillBad), { profile: WASM32_KERNEL_PROFILE }).ok, false);
});

test("kernel profiles fail closed on wrong sharedness, extra imports, start, active data, mutable globals, and trapping ops", () => {
  const baseBody = [0x00, 0x20, 0x00, 0x0f];

  // Wrong sharedness in both directions.
  const shMod = buildKernelModule({ shared: true, minPages: 1, maxPages: 1, body: baseBody });
  assert.equal(validateWasmModuleBytes(Array.from(shMod), { profile: WASM32_KERNEL_PROFILE }).code, "wasm-invalid-limits");
  assert.equal(
    validateWasmImportForProfile(
      {
        module: "env",
        name: "memory",
        desc: { kind: "memory", memoryType: { limits: { min: 1, max: 1, shared: true } } },
      },
      null,
      WASM32_KERNEL_PROFILE,
    ).ok,
    false,
  );
  const unMod = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: baseBody });
  assert.equal(validateWasmModuleBytes(Array.from(unMod), { profile: WASM32_KERNEL_THREADS_PROFILE }).code, "shared-memory-required");

  // Non-memory import refused.
  const extraImp = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: baseBody, withExtraImport: true });
  assert.equal(validateWasmModuleBytes(Array.from(extraImp), { profile: WASM32_KERNEL_PROFILE }).code, "import-not-allowed");

  // Exceeds 65,536-page ceiling.
  const tooBig = buildKernelModule({ shared: false, minPages: 1, maxPages: 65537, body: baseBody });
  assert.equal(validateWasmModuleBytes(Array.from(tooBig), { profile: WASM32_KERNEL_PROFILE }).code, "memory-limit-exceeded");

  // Start function refused.
  const withStart = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: baseBody, withStart: true });
  assert.equal(verifyWasmModuleLeaf(Array.from(withStart), { profile: WASM32_KERNEL_PROFILE }).code, "wasm-start-disallowed");

  // Active data segment refused.
  const withData = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: baseBody, withActiveData: true });
  assert.equal(verifyWasmModuleLeaf(Array.from(withData), { profile: WASM32_KERNEL_PROFILE }).code, "wasm-active-data-disallowed");

  // Mutable global refused.
  const withMut = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: baseBody, withMutableGlobal: true });
  assert.equal(verifyWasmModuleLeaf(Array.from(withMut), { profile: WASM32_KERNEL_PROFILE }).code, "wasm-mutable-global-disallowed");

  // Reachable `unreachable` refused (unlike trailing 0x00 slack after `return`).
  const reachTrap = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: [0x00, 0x00] });
  assert.equal(verifyWasmModuleLeaf(Array.from(reachTrap), { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");

  // Unproven trapping scalar div_u (0x6e) and i32.trunc_f32_s (0xa8) refused;
  // proven non-zero constant div_u (by 2) is admitted in strictKernel.
  const unguardedDivBody = [0x00, 0x20, 0x00, 0x20, 0x00, 0x6e, 0x0f];
  const withUnguardedDiv = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: unguardedDivBody });
  assert.equal(verifyWasmModuleLeaf(Array.from(withUnguardedDiv), { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");

  const safeConstDivBody = [0x00, 0x20, 0x00, 0x41, 0x02, 0x6e, 0x0f];
  const withSafeConstDiv = buildKernelModule({ shared: false, minPages: 1, maxPages: 1, body: safeConstDivBody });
  assert.equal(verifyWasmModuleLeaf(Array.from(withSafeConstDiv), { profile: WASM32_KERNEL_PROFILE }).ok, true);

  const truncBody = [0x00, 0x20, 0x00, 0xa8, 0x0f];
  const withTrunc = buildKernelModule({
    shared: false,
    minPages: 1,
    maxPages: 1,
    params: [0x7d],
    results: [0x7f],
    body: truncBody,
  });
  assert.equal(verifyWasmModuleLeaf(Array.from(withTrunc), { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");

  // Non-trapping i32.reinterpret_f32 (0xbc) and SIMD i32x4.trunc_sat_f32x4_s (0xfd 0xf8 0x01) are allowed.
  const reinterpBody = [0x00, 0x20, 0x00, 0xbc, 0x0f];
  const withReinterp = buildKernelModule({
    shared: false,
    minPages: 1,
    maxPages: 1,
    params: [0x7d],
    results: [0x7f],
    body: reinterpBody,
  });
  assert.equal(verifyWasmModuleLeaf(Array.from(withReinterp), { profile: WASM32_KERNEL_PROFILE }).ok, true);
});

test("fuzz --wasm and catalog profile intersection support unshared imported env.memory", () => {
  const mod = buildKernelModule({
    shared: false,
    minPages: 1,
    maxPages: 1,
    body: guardedLoadBody(65536 - 4),
    padSlot: 128,
  });
  const fuzzRes = runWasmFuzz({
    filePath: "<mem>",
    wasmBytes: mod,
    exportName: "run",
    iterations: 20,
    seed: 7,
    maxMemoryBytes: 65536 * 2,
  });
  assert.equal(fuzzRes.kind, "report");
  if (fuzzRes.kind === "report") {
    assert.equal(fuzzRes.report.faults.length, 0);
  }

  // Contract intersection preserves allowUnsharedMemoryImport.
  const contract: WasmRoutineContract = {
    schema: "zerolang-wasm-contract-v1",
    id: "wasm/test_kernel",
    version: "0.0.0",
    target: "wasm32-browser",
    isa_profile: "zerolang-wasm32-kernel-v1",
    verification_mode: "self_verified",
    worker_only: false,
    code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    code_bytes: mod.length,
    export: "run",
    abi: {
      params: [{ index: 0, name: "p", type: "i32" }],
      results: [{ index: 0, name: "v", type: "i32" }],
    },
    memory: {
      shared: false,
      min_pages: 1,
      max_pages: 1,
      side_effect_class: "mem_write",
    },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const inter = intersectWasmProfileWithContract(WASM32_KERNEL_PROFILE, contract);
  assert.equal(inter.ok, true);
  if (inter.ok) {
    assert.equal(inter.profile.imports.allowUnsharedMemoryImport, true);
  }

  // CLI round-trip (runs under both Node and dist/zero).
  const dir = mkdtempSync(join(tmpdir(), "zerolang-kernel-profile-"));
  try {
    const wasmPath = join(dir, "k.wasm");
    writeFileSync(wasmPath, mod);
    const valCli = runCli(["validate-wasm", "--wasm", wasmPath, "--profile", "zerolang-wasm32-kernel-v1", "--require-padded"]);
    assert.equal(valCli.status, 0, valCli.stderr);
    const verCli = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--profile", "zerolang-wasm32-kernel-v1"]);
    assert.equal(verCli.status, 0, verCli.stderr);
    const fuzzCli = runCli(["fuzz", "--wasm", wasmPath, "--invoke", "run", "--iterations", "10", "--seed", "1"]);
    assert.equal(fuzzCli.status, 0, fuzzCli.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
