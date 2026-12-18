/**
 * Tests for examples/ocean-wasm/ (ocean.hex + ocean.wgsl + index.html).
 *
 * Verifies formatting, offset/comment linting, packing, Core+SIMD validation
 * (--require-padded), static leaf verification across all 14 functions,
 * interpreter tracing, V8 execution, 9-entry GPU buffer table & uniform packing,
 * baked static tLUT/tCap textures, bit-exact 10-second loop wrap across all 9
 * GPU upload buffers, and WGSL/HTML companion files.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runCli } from "../../test/harness.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const HEX_PATH = join(HERE, "ocean.hex");
const WGSL_PATH = join(HERE, "ocean.wgsl");
const HTML_PATH = join(HERE, "index.html");

test("examples/ocean-wasm passes fmt, lint-offsets, lint, pack, validate-wasm, verify-wasm-leaf, trace, and V8 SIMD simulation", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-ocean-wasm-"));
  const wasmPath = join(dir, "ocean.wasm");
  try {
    const fmt = runCli(["fmt", "--target", "wasm32-browser", "--file", HEX_PATH, "--check"]);
    assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

    const lo = runCli(["lint-offsets", "--target", "wasm32-browser", "--file", HEX_PATH]);
    assert.equal(lo.status, 0, lo.stdout + lo.stderr);

    const lint = runCli(["lint", "--target", "wasm32-browser", "--file", HEX_PATH]);
    assert.equal(lint.status, 0, lint.stdout + lint.stderr);

    const pack = runCli(["pack", "--file", HEX_PATH, "--out", wasmPath]);
    assert.equal(pack.status, 0, pack.stdout + pack.stderr);

    const val = runCli([
      "validate-wasm",
      "--wasm",
      wasmPath,
      "--target",
      "wasm32-browser",
      "--require-padded",
      "--json",
    ]);
    assert.equal(val.status, 0, val.stdout + val.stderr);
    const valJson = JSON.parse(val.stdout) as { ok: boolean; facts?: { definedFuncs: number; usesSimd: boolean } };
    assert.equal(valJson.ok, true);
    assert.equal(valJson.facts?.definedFuncs, 14);
    assert.equal(valJson.facts?.usesSimd, true);

    const ver = runCli([
      "verify-wasm-leaf",
      "--wasm",
      wasmPath,
      "--target",
      "wasm32-browser",
      "--json",
    ]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verJson = JSON.parse(ver.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(verJson.ok, true);
    assert.equal(verJson.code, "verified");
    assert.ok(verJson.message.includes("verified 14 wasm32 function(s)"));

    const tr = runCli([
      "trace",
      "--wasm",
      wasmPath,
      "--invoke",
      "buffer_table_ptr",
      "--fuel",
      "1000",
      "--max-steps",
      "16",
      "--json",
    ]);
    assert.equal(tr.status, 0, tr.stdout + tr.stderr);
    const trJson = JSON.parse(tr.stdout) as { status: string; steps: number; values: { hex: string }[] };
    assert.equal(trJson.status, "returned");
    assert.equal(trJson.values[0]?.hex, "0x00485140");

    const wasmBytes = readFileSync(wasmPath);
    assert.equal(wasmBytes.length, 6347);
    assert.equal(WebAssembly.validate(wasmBytes), true, "V8 WebAssembly.validate accepts ocean.wasm");

    const inst = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes));
    const exp = inst.exports as {
      memory: WebAssembly.Memory;
      prepare: (t: number) => number;
      step_frame: (w: number, h: number, timeMs: number, flags: number) => number;
      buffer_table_ptr: () => number;
    };

    const tptr = exp.buffer_table_ptr();
    assert.equal(tptr, 0x485140);
    const tbl = new Uint32Array(exp.memory.buffer, tptr, 18);
    assert.deepEqual(Array.from(tbl), [
      0x485100, 64,
      0x180000, 1048576,
      0x280000, 524288,
      0x300000, 1048576,
      0x400000, 524288,
      0x483000, 4096,
      0x484000, 4096,
      0x500000, 1048576,
      0x600000, 262144,
    ]);

    // Step frame at t = 3.5 s and verify uniforms, wave height bounds, and baked LUTs
    const uptr = exp.step_frame(1080, 1080, 3500, 0);
    assert.equal(uptr, 0x485100);
    const u = new Float32Array(exp.memory.buffer, uptr, 16);
    assert.equal(u[0], 1080);
    assert.equal(u[1], 1080);
    assert.equal(u[2], 3.5);
    assert.ok(u[8]! > 1.0 && u[8]! < 15.0, "H_max_exact is a finite positive wave crest");
    assert.ok(u[9]! < -1.0 && u[9]! > -15.0, "H_min_exact is a finite negative wave trough");

    const tLUT = new Float32Array(exp.memory.buffer, 0x500000, 16);
    const tCap = new Float32Array(exp.memory.buffer, 0x600000, 16);
    assert.ok(tLUT[0]! > 0.1 && tLUT[0]! < 1.0, "baked Cloud FBM LUT populated");
    assert.ok(tLUT[1]! > 0.0 && tLUT[1]! < 1.0, "baked Foam FBM LUT populated");
    assert.ok(Math.abs(tCap[0]!) > 1e-4 && Math.abs(tCap[2]!) > 1e-4, "baked Capillary LUT populated");

    // Bit-exact 10-second loop wrap across all 9 GPU upload buffers (t = 0 ms vs t = 10,000 ms)
    exp.step_frame(1080, 1080, 0, 0);
    const snap0: Uint8Array[] = [];
    for (let i = 0; i < 9; i++) {
      snap0.push(new Uint8Array(exp.memory.buffer, tbl[i * 2]!, tbl[i * 2 + 1]!).slice());
    }
    exp.step_frame(1080, 1080, 10000, 0);
    let diffBytes = 0;
    for (let i = 0; i < 9; i++) {
      const cur = new Uint8Array(exp.memory.buffer, tbl[i * 2]!, tbl[i * 2 + 1]!);
      for (let k = 0; k < cur.length; k++) {
        if (cur[k] !== snap0[i]![k]) diffBytes++;
      }
    }
    assert.equal(diffBytes, 0, "t = 10000 ms wraps bit-exactly to t = 0 ms across all 9 GPU buffers");

    // Companion 136-line texture-backed WGSL shader and WebGPU loader page exist
    const wgsl = readFileSync(WGSL_PATH, "utf8");
    assert.ok(wgsl.includes("@binding(0)") && wgsl.includes("@binding(9)"));
    assert.ok(wgsl.includes("textureSampleLevel") && wgsl.includes("fn vs_main") && wgsl.includes("fn fs_main"));
    const html = readFileSync(HTML_PATH, "utf8");
    assert.ok(html.includes("ocean.wasm") && html.includes("ocean.wgsl") && html.includes("writeTexture"));
    assert.ok(html.includes("ResizeObserver") && html.includes("fallback") && html.includes("updateDrs"));
    assert.ok(html.includes("viewport-fit=cover") && html.includes("touch-action: none") && html.includes("safe-area-inset"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
