/**
 * Positive and negative tests for `--allow-unbounded-memory` on `zero verify-wasm-leaf` and
 * `zero validate-wasm` (handling LLVM-emitted `(memory N)` modules without an explicit max).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { WASM32_LEAF_PROFILE, WASM32_WASI_PROFILE } from "../src/wasm/targets.ts";
import { validateWasmModuleBytes } from "../src/wasm/validate.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";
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

function strBytes(s: string): number[] {
  const out = uleb(s.length);
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

/**
 * Builds a wasm32 module with an LLVM-style unbounded memory `(memory min)` (flags=0x00, no max).
 */
function buildNoMaxMemoryModule(opts: { minPages: number; withMemoryGrow?: boolean }): number[] {
  const typeSec = section(1, [
    1,
    0x60, 2, 0x7f, 0x7f, 1, 0x7f, // (i32, i32) -> i32
  ]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 0x00, ...uleb(opts.minPages)]); // flags=0x00 (no max)
  const expSec = section(7, [
    2,
    ...strBytes("memory"), 0x02, 0,
    ...strBytes("add_u32"), 0x00, 0,
  ]);
  const body = opts.withMemoryGrow
    ? [0x00, 0x41, 0x01, 0x40, 0x00, 0x0b] // i32.const 1; memory.grow 0; end
    : [0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b]; // local.get 0; local.get 1; i32.add; end
  const codeSec = section(10, [1, ...uleb(body.length), ...body]);
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ];
}

test("verify-wasm-leaf and validate-wasm accept LLVM-style no-max memories under --allow-unbounded-memory while keeping default and memory.grow fail-closed", () => {
  const leafMod = buildNoMaxMemoryModule({ minPages: 1 });
  const mod = buildNoMaxMemoryModule({ minPages: 2 });

  // 1. Default without opt-in still fails closed with memory-unbounded.
  assert.equal(validateWasmModuleBytes(leafMod, { profile: WASM32_LEAF_PROFILE }).code, "memory-unbounded");
  assert.equal(verifyWasmModuleLeaf(leafMod, { profile: WASM32_LEAF_PROFILE }).code, "memory-unbounded");
  assert.equal(verifyWasmModuleLeaf(mod, { profile: WASM32_WASI_PROFILE }).code, "memory-unbounded");

  // 2. Opt-in allowUnboundedMemory accepts `(memory 1)` on wasm32-core and `(memory 2)` on wasm32-wasi when memory.grow is absent.
  const valOk = validateWasmModuleBytes(leafMod, { profile: WASM32_LEAF_PROFILE, allowUnboundedMemory: true });
  assert.equal(valOk.ok, true, valOk.message);
  const verOk = verifyWasmModuleLeaf(leafMod, { profile: WASM32_LEAF_PROFILE, allowUnboundedMemory: true });
  assert.equal(verOk.ok, true, verOk.message);
  assert.equal(verOk.assumptions?.hostMemoryUnboundedMax, true);

  const wasiOk = verifyWasmModuleLeaf(mod, { profile: WASM32_WASI_PROFILE, allowUnboundedMemory: true });
  assert.equal(wasiOk.ok, true, wasiOk.message);
  assert.equal(wasiOk.assumptions?.hostMemoryUnboundedMax, true);

  // 3. Negative: memory.grow is STILL refused even with allowUnboundedMemory.
  const growMod = buildNoMaxMemoryModule({ minPages: 2, withMemoryGrow: true });
  const growFail = verifyWasmModuleLeaf(growMod, { profile: WASM32_WASI_PROFILE, allowUnboundedMemory: true });
  assert.equal(growFail.ok, false);

  // 4. Negative: combining allowUnboundedMemory + allowBoundedMemoryGrow fails closed.
  const comboFail = verifyWasmModuleLeaf(mod, {
    profile: WASM32_WASI_PROFILE,
    allowUnboundedMemory: true,
    allowBoundedMemoryGrow: true,
  });
  assert.equal(comboFail.ok, false);
  assert.equal(comboFail.code, "memory-grow-unbounded");

  // 5. Negative: min > profile.memory.maxPages fails closed even with allowUnboundedMemory.
  const hugeMin = buildNoMaxMemoryModule({ minPages: 500 });
  const hugeFail = verifyWasmModuleLeaf(hugeMin, { profile: WASM32_WASI_PROFILE, allowUnboundedMemory: true });
  assert.equal(hugeFail.ok, false);

  // 6. CLI parity on both verify-wasm-leaf and validate-wasm.
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-nomax-"));
  try {
    const wasmPath = join(dir, "llvm_nomax.wasm");
    writeFileSync(wasmPath, Uint8Array.from(mod));

    const defCli = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-wasi"]);
    assert.equal(defCli.status, 1);
    assert.equal((JSON.parse(defCli.stdout) as { code: string }).code, "memory-unbounded");

    const okCli = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-wasi", "--allow-unbounded-memory"]);
    assert.equal(okCli.status, 0, okCli.stderr + okCli.stdout);
    assert.equal((JSON.parse(okCli.stdout) as { ok: boolean }).ok, true);

    // Cache isolation regression: --allow-unbounded-memory with --cache-dir must NEVER leak into strict verification.
    const cacheDir = join(dir, "vcache");
    const cachedOptIn = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--cache-dir", cacheDir,
    ]);
    assert.equal(cachedOptIn.status, 0, cachedOptIn.stderr + cachedOptIn.stdout);
    const cachedStrict = runCli([
      "verify-wasm-leaf",
      "--wasm", wasmPath,
      "--target", "wasm32-wasi",
      "--cache-dir", cacheDir,
    ]);
    assert.equal(cachedStrict.status, 1, cachedStrict.stderr + cachedStrict.stdout);
    assert.equal((JSON.parse(cachedStrict.stdout) as { code: string }).code, "memory-unbounded");

    const valCli = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-wasi", "--allow-unbounded-memory"]);
    assert.equal(valCli.status, 0, valCli.stderr + valCli.stdout);
    assert.equal((JSON.parse(valCli.stdout) as { ok: boolean }).ok, true);

    // Optional real clang --target=wasm32 test if wasm-ld is available.
    if (spawnSync("which", ["clang"], { encoding: "utf8" }).status === 0 && spawnSync("which", ["wasm-ld"], { encoding: "utf8" }).status === 0) {
      const cSrc = join(dir, "leaf.c");
      const cWasm = join(dir, "clang_leaf.wasm");
      writeFileSync(cSrc, "unsigned int add_u32(unsigned int a, unsigned int b) { return a + b; }\n");
      const cc = spawnSync("clang", ["--target=wasm32", "-O2", "-nostdlib", "-Wl,--no-entry", "-Wl,--export=add_u32", "-o", cWasm, cSrc], { encoding: "utf8" });
      if (cc.status === 0) {
        const clangCli = runCli(["verify-wasm-leaf", "--wasm", cWasm, "--target", "wasm32-wasi", "--func", "add_u32", "--allow-unbounded-memory"]);
        assert.equal(clangCli.status, 0, clangCli.stderr + clangCli.stdout);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: verify-wasm-leaf --max-func-bytes raises cap cleanly without poisoning cache and rejects invalid bounds", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-maxfunc-"));
  const cacheDir = join(dir, "cache");
  try {
    // Build a valid >64 KiB WASM leaf body (70000 nop bytes + i32.const 7 + end) with bounded 1-page memory.
    const body: number[] = [0x00]; // 0 locals
    for (let i = 0; i < 70000; i++) body.push(0x01); // nop
    body.push(0x41, 0x07, 0x0b); // i32.const 7; end
    const encodeUleb = (v: number): number[] => {
      const out: number[] = [];
      let n = v;
      do {
        let b = n & 0x7f;
        n >>>= 7;
        if (n !== 0) b |= 0x80;
        out.push(b);
      } while (n !== 0);
      return out;
    };
    const sec = (id: number, payload: number[]): number[] => [id, ...encodeUleb(payload.length), ...payload];
    const typeSec = sec(1, [1, 0x60, 0x00, 0x01, 0x7f]); // () -> i32
    const funcSec = sec(3, [1, 0]);
    const memSec = sec(5, [1, 0x01, 0x01, 0x01]); // bounded [1, 1]
    const expSec = sec(7, [1, 1, 0x66, 0x00, 0]); // export "f"
    const codeSec = sec(10, [1, ...encodeUleb(body.length), ...body]);
    const wasmBytes = Uint8Array.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
    const wasmPath = join(dir, "big_leaf.wasm");
    writeFileSync(wasmPath, wasmBytes);

    // 1. Default strict run refuses >64 KiB body with capacity-overflow.
    const strict1 = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-wasi"]);
    assert.equal(strict1.status, 1, strict1.stderr + strict1.stdout);
    assert.equal((JSON.parse(strict1.stdout) as { code: string }).code, "capacity-overflow");

    // 2. --max-func-bytes 131072 accepts it cleanly AND does not poison --cache-dir for strict runs.
    const raised = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-wasi", "--max-func-bytes", "131072", "--cache-dir", cacheDir]);
    assert.equal(raised.status, 0, raised.stderr + raised.stdout);
    assert.equal((JSON.parse(raised.stdout) as { ok: boolean }).ok, true);

    const strictAfter = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-wasi", "--cache-dir", cacheDir]);
    assert.equal(strictAfter.status, 1, strictAfter.stderr + strictAfter.stdout);
    assert.equal((JSON.parse(strictAfter.stdout) as { code: string }).code, "capacity-overflow");

    // 3. Negative bounds fail closed with exit 2.
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--max-func-bytes", "0"]).status, 2);
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--max-func-bytes", "999999"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: --max-module-bytes raises 1 MiB module cap across validate-wasm, verify-wasm-leaf, and coverage --wasm (plus --allow-unbounded-memory)", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-maxmod-"));
  const cacheDir = join(dir, "cache");
  try {
    // Build a valid ~1.15 MiB WASM module with unbounded memory + a trailing custom section.
    const baseMod = Uint8Array.from(buildNoMaxMemoryModule({ minPages: 1 }));
    const customPayload = new Uint8Array(1_150_000);
    customPayload[0] = 3; // name len = 3 ("pad")
    customPayload[1] = 0x70;
    customPayload[2] = 0x61;
    customPayload[3] = 0x64;
    const header = [0, ...uleb(customPayload.length)];
    const bigMod = new Uint8Array(baseMod.length + header.length + customPayload.length);
    bigMod.set(baseMod, 0);
    bigMod.set(header, baseMod.length);
    bigMod.set(customPayload, baseMod.length + header.length);

    const bigPath = join(dir, "big_unbounded.wasm");
    writeFileSync(bigPath, bigMod);
    const casesPath = join(dir, "cases.json");
    writeFileSync(
      casesPath,
      JSON.stringify({ cases: [{ name: "c0", invoke: "add_u32", args: ["i32:2", "i32:3"], expect: ["i32:5"] }] }),
    );

    // 1. Default 1 MiB cap refuses across validate-wasm, verify-wasm-leaf, and coverage --wasm.
    const defVal = runCli(["validate-wasm", "--wasm", bigPath, "--target", "wasm32-wasi", "--allow-unbounded-memory"]);
    assert.equal(defVal.status, 1);
    assert.equal((JSON.parse(defVal.stdout) as { code: string }).code, "module-too-large");

    const defVer = runCli(["verify-wasm-leaf", "--wasm", bigPath, "--target", "wasm32-wasi", "--allow-unbounded-memory"]);
    assert.equal(defVer.status, 1);
    assert.equal((JSON.parse(defVer.stdout) as { code: string }).code, "module-too-large");

    const defCov = runCli(["coverage", "--wasm", bigPath, "--target", "wasm32-wasi", "--cases", casesPath]);
    assert.equal(defCov.status, 1);

    // 2. Opt-in --max-module-bytes passes across validate-wasm, verify-wasm-leaf (without poisoning cache), and coverage --wasm.
    const okVal = runCli([
      "validate-wasm",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--max-module-bytes", "2097152",
    ]);
    assert.equal(okVal.status, 0, okVal.stderr + okVal.stdout);
    assert.equal((JSON.parse(okVal.stdout) as { ok: boolean }).ok, true);

    const okVer = runCli([
      "verify-wasm-leaf",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--max-module-bytes", "2097152",
      "--cache-dir", cacheDir,
    ]);
    assert.equal(okVer.status, 0, okVer.stderr + okVer.stdout);
    assert.equal((JSON.parse(okVer.stdout) as { ok: boolean }).ok, true);

    const strictAfter = runCli([
      "verify-wasm-leaf",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--cache-dir", cacheDir,
    ]);
    assert.equal(strictAfter.status, 1);
    assert.equal((JSON.parse(strictAfter.stdout) as { code: string }).code, "module-too-large");

    // coverage --wasm without --allow-unbounded-memory still fails closed with memory-unbounded.
    const covNoUnb = runCli([
      "coverage",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--cases", casesPath,
      "--max-module-bytes", "2097152",
    ]);
    assert.equal(covNoUnb.status, 1);
    assert.equal((JSON.parse(covNoUnb.stdout) as { code: string }).code, "memory-unbounded");

    // coverage --wasm with --allow-unbounded-memory + --max-module-bytes succeeds cleanly!
    const okCov = runCli([
      "coverage",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--cases", casesPath,
      "--allow-unbounded-memory",
      "--max-module-bytes", "2097152",
    ]);
    assert.equal(okCov.status, 0, okCov.stderr + okCov.stdout);
    assert.equal((JSON.parse(okCov.stdout) as { ok: boolean }).ok, true);

    // 2b. --scope paths on both validate-wasm and verify-wasm-leaf must honor raised AND lowered --max-module-bytes!
    const scopedValOk = runCli([
      "validate-wasm",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--max-module-bytes", "2097152",
      "--scope", "add_u32",
    ]);
    assert.equal(scopedValOk.status, 0, scopedValOk.stderr + scopedValOk.stdout);
    assert.equal((JSON.parse(scopedValOk.stdout) as { ok: boolean }).ok, true);

    const scopedValSmall = runCli([
      "validate-wasm",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--max-module-bytes", "64",
      "--scope", "add_u32",
    ]);
    assert.equal(scopedValSmall.status, 1, scopedValSmall.stderr + scopedValSmall.stdout);
    assert.equal((JSON.parse(scopedValSmall.stdout) as { code: string }).code, "module-too-large");

    const scopedVerOk = runCli([
      "verify-wasm-leaf",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--max-module-bytes", "2097152",
      "--scope", "add_u32",
    ]);
    assert.equal(scopedVerOk.status, 0, scopedVerOk.stderr + scopedVerOk.stdout);
    assert.equal((JSON.parse(scopedVerOk.stdout) as { ok: boolean }).ok, true);

    const scopedVerSmall = runCli([
      "verify-wasm-leaf",
      "--wasm", bigPath,
      "--target", "wasm32-wasi",
      "--allow-unbounded-memory",
      "--max-module-bytes", "64",
      "--scope", "add_u32",
    ]);
    assert.equal(scopedVerSmall.status, 1, scopedVerSmall.stderr + scopedVerSmall.stdout);
    assert.equal((JSON.parse(scopedVerSmall.stdout) as { code: string }).code, "module-too-large");

    // 3. Invalid --max-module-bytes bounds fail closed with usage exit 2.
    assert.equal(runCli(["validate-wasm", "--wasm", bigPath, "--max-module-bytes", "0"]).status, 2);
    assert.equal(runCli(["validate-wasm", "--wasm", bigPath, "--max-module-bytes", "20000000"]).status, 2);
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", bigPath, "--max-module-bytes", "0"]).status, 2);
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", bigPath, "--max-module-bytes", "20000000"]).status, 2);
    assert.equal(runCli(["coverage", "--wasm", bigPath, "--cases", casesPath, "--max-module-bytes", "0"]).status, 2);
    assert.equal(runCli(["coverage", "--wasm", bigPath, "--cases", casesPath, "--max-module-bytes", "20000000"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: coverage --wasm supports --profile (e.g. zerolang-wasm32-simd-v1 for 16-page compiler modules) and rejects unknown/mismatched profiles", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-cov-prof-"));
  try {
    // Unbounded 16-page wasm32 module (matches default rustc/zig freestanding output; exceeds 1-page leaf-v1)
    const mod16 = Uint8Array.from(buildNoMaxMemoryModule({ minPages: 16 }));
    const wasmPath = join(dir, "m16.wasm");
    const casesPath = join(dir, "cases.json");
    writeFileSync(wasmPath, mod16);
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [{ name: "c1", invoke: "add_u32", args: ["i32:19", "i32:23"], expect: ["i32:42"] }],
      }),
    );

    // Default leaf-v1 profile rejects 16-page memory even with --allow-unbounded-memory
    const defRes = runCli([
      "coverage", "--wasm", wasmPath, "--cases", casesPath, "--target", "wasm32-core", "--allow-unbounded-memory",
    ]);
    assert.equal(defRes.status, 1, defRes.stderr + defRes.stdout);

    // Explicit --profile zerolang-wasm32-simd-v1 (16-page ceiling) passes with 100% instruction coverage
    const simdRes = runCli([
      "coverage", "--wasm", wasmPath, "--cases", casesPath,
      "--profile", "zerolang-wasm32-simd-v1", "--allow-unbounded-memory", "--format", "json",
    ]);
    assert.equal(simdRes.status, 0, simdRes.stderr + simdRes.stdout);
    const report = JSON.parse(simdRes.stdout) as {
      ok: boolean;
      target: string;
      summary: { instructions: { covered: number; total: number }; routines: { covered: number; total: number } };
    };
    assert.equal(report.ok, true);
    assert.equal(report.target, "wasm32-core");
    assert.equal(report.summary.routines.covered, 1);
    assert.equal(report.summary.instructions.covered, report.summary.instructions.total);

    // Negative: unknown profile and mismatched --target/--profile fail closed (exit 1)
    assert.equal(
      runCli(["coverage", "--wasm", wasmPath, "--cases", casesPath, "--profile", "not-a-profile"]).status,
      1,
    );
    assert.equal(
      runCli([
        "coverage", "--wasm", wasmPath, "--cases", casesPath,
        "--target", "wasm64-core", "--profile", "zerolang-wasm32-simd-v1", "--allow-unbounded-memory",
      ]).status,
      1,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
