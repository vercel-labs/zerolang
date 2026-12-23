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
import { runCli } from "../../../test/harness.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const EXAMPLE_DIR = dirname(HERE);
const HEX_PATH = join(EXAMPLE_DIR, "src", "wasm32", "ocean.hex");
const WGSL_PATH = join(EXAMPLE_DIR, "ocean.wgsl");
const HTML_PATH = join(EXAMPLE_DIR, "index.html");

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
    assert.equal(wasmBytes.length, 5970);
    assert.equal(WebAssembly.validate(wasmBytes), true, "V8 WebAssembly.validate accepts ocean.wasm");

    // The committed binary must stay identical to what zero pack builds from src/wasm32/ocean.hex.
    const committedWasm = readFileSync(join(EXAMPLE_DIR, "ocean.wasm"));
    assert.equal(committedWasm.length, wasmBytes.length, "committed ocean.wasm has the packed length");
    assert.deepEqual(committedWasm, wasmBytes, "committed ocean.wasm matches zero pack of ocean.hex");
    const decodedDrift = Buffer.from(wasmBytes);
    decodedDrift[0] ^= 0xff;
    assert.notDeepEqual(decodedDrift, committedWasm, "a changed byte is detected as drift");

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
    assert.ok(html.includes("Could not load the ocean program"), "load failures get their own fallback title");
    assert.ok(html.includes("Could not start the ocean simulation"), "instantiate failures get their own fallback title");
    assert.ok(html.includes("fallback-title"), "fallback headline is set per failure");
    assert.ok(html.includes("ResizeObserver") && html.includes("fallback") && html.includes("updateDrs"));
    assert.ok(html.includes("viewport-fit=cover") && html.includes("touch-action: none") && html.includes("safe-area-inset"));
    assert.ok(html.includes("adapter.limits.maxTextureDimension2D"), "uses adapter maxTextureDimension2D limit");
    assert.ok(!html.includes("Math.min(device.limits.maxTextureDimension2D || 4096, 4096)"), "no hardcoded 4096 cap");

    // Regression: uniform aspect-preserving clamp when DPR-scaled dimensions exceed maxTex (e.g. 5000x2000)
    const fitMatch = /function fitAspectDims\(rawW, rawH, maxDim\)\s*\{[\s\S]*?\n  \}/.exec(html);
    assert.ok(fitMatch, "fitAspectDims helper present in index.html");
    const fitAspectDims = new Function(`"use strict"; ${fitMatch[0]}; return fitAspectDims;`)() as (
      rawW: number,
      rawH: number,
      maxDim: number,
    ) => [number, number];
    const [w4k, h4k] = fitAspectDims(5000, 2000, 4096);
    assert.equal(w4k, 4096);
    assert.equal(h4k, 1638);
    assert.ok(Math.abs(w4k / h4k - 5000 / 2000) < 0.01, "5000x2000 clamped to 4096 preserves 2.5:1 aspect");
    const [w8k, h8k] = fitAspectDims(5000, 2000, 8192);
    assert.deepEqual([w8k, h8k], [5000, 2000], "5000x2000 fits unscaled under 8192 maxTex");
    const [pw, ph] = fitAspectDims(2000, 5000, 4096);
    assert.equal(ph, 4096);
    assert.equal(pw, 1638);
    assert.ok(Math.abs(pw / ph - 2000 / 5000) < 0.01, "2000x5000 clamped to 4096 preserves 0.4:1 aspect");

    // Regression: paused camera changes (keys 1/2/3) patch camera+flags uniforms from Wasm constant pool
    // and redraw once without recomputing the wave field.
    const camOffMatch = /const CAM_OFFSETS = \[[^\]]+\];[\s\S]*?function cameraOffsetForFlags\(f\)\s*\{[\s\S]*?\n  \}/.exec(html);
    assert.ok(camOffMatch, "cameraOffsetForFlags helper present in index.html");
    const cameraOffsetForFlags = new Function(`"use strict"; ${camOffMatch[0]}; return cameraOffsetForFlags;`)() as (
      f: number,
    ) => number;
    for (const flag of [0, 2, 4, 6]) {
      exp.step_frame(1080, 1080, 3500, flag);
      const packedCam = new Uint8Array(exp.memory.buffer, 0x485100 + 16, 16).slice();
      const poolCam = new Uint8Array(exp.memory.buffer, cameraOffsetForFlags(flag), 16);
      assert.deepEqual(poolCam, packedCam, `camera pool bytes match step_frame uniforms for flags=${flag}`);
    }
    const redrawCamMatch = /function redrawAtNewCamera\(\)\s*\{[\s\S]*?\n  \}/.exec(html);
    assert.ok(redrawCamMatch, "redrawAtNewCamera helper present in index.html");
    assert.ok(redrawCamMatch[0].includes("writeBuffer(uBuf, 16, memBytes"), "patches camera uniform at offset 16");
    assert.ok(redrawCamMatch[0].includes("writeBuffer(uBuf, 40, flagsPatch)"), "patches flags uniform at offset 40");
    assert.ok(redrawCamMatch[0].includes("encodeAndSubmitPass()"), "submits one render pass");
    assert.ok(!redrawCamMatch[0].includes("step_frame"), "does not recompute wave field in Wasm");
    assert.ok(html.includes("if (paused && wavesUploaded) redrawAtNewCamera()"), "redraws once on paused camera change");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
