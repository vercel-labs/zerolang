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
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { runCli } from "../../../test/harness.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const EXAMPLE_DIR = dirname(HERE);
const HEX_PATH = join(EXAMPLE_DIR, "src", "wasm32", "ocean.hex");
const THREADS_HEX_PATH = join(EXAMPLE_DIR, "src", "wasm32", "ocean-threads.hex");
const WGSL_PATH = join(EXAMPLE_DIR, "ocean.wgsl");
const HTML_PATH = join(EXAMPLE_DIR, "index.html");
const WORKER_JS_PATH = join(EXAMPLE_DIR, "ocean-threads-worker.js");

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
    assert.equal(wasmBytes.length, 7197);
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

    // Numerical fidelity: compare fused radix-4 SIMD IFFT, single-division slopes, and L2-hot
    // block_bounds Pass 1 against an independent textbook radix-2 2D IFFT + finite-difference oracle.
    exp.step_frame(1080, 1080, 3500, 0);
    const refIfft1d = (re: Float64Array, im: Float64Array): void => {
      const n = 256;
      for (let i = 1, j = 0; i < n; i++) {
        let bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) {
          const tr = re[i]!; re[i] = re[j]!; re[j] = tr;
          const ti = im[i]!; im[i] = im[j]!; im[j] = ti;
        }
      }
      for (let len = 2; len <= n; len <<= 1) {
        const half = len >> 1;
        const ang = (2 * Math.PI) / len;
        for (let i = 0; i < n; i += len) {
          for (let k = 0; k < half; k++) {
            const wr = Math.cos(ang * k);
            const wi = Math.sin(ang * k);
            const u = i + k;
            const v = u + half;
            const vr = re[v]! * wr - im[v]! * wi;
            const vi = re[v]! * wi + im[v]! * wr;
            re[v] = re[u]! - vr;
            im[v] = im[u]! - vi;
            re[u] = re[u]! + vr;
            im[u] = im[u]! + vi;
          }
        }
      }
    };
    const refIfft2d = (re: Float64Array, im: Float64Array): Float64Array => {
      const rowRe = new Float64Array(256);
      const rowIm = new Float64Array(256);
      for (let r = 0; r < 256; r++) {
        const off = r * 256;
        for (let c = 0; c < 256; c++) { rowRe[c] = re[off + c]!; rowIm[c] = im[off + c]!; }
        refIfft1d(rowRe, rowIm);
        for (let c = 0; c < 256; c++) { re[off + c] = rowRe[c]!; im[off + c] = rowIm[c]!; }
      }
      for (let c = 0; c < 256; c++) {
        for (let r = 0; r < 256; r++) { rowRe[r] = re[r * 256 + c]!; rowIm[r] = im[r * 256 + c]!; }
        refIfft1d(rowRe, rowIm);
        for (let r = 0; r < 256; r++) { re[r * 256 + c] = rowRe[r]!; im[r * 256 + c] = rowIm[r]!; }
      }
      return re;
    };
    const checkPsnr = (label: string, actual: Float32Array, expected: Float64Array, minDb: number, maxErr: number): void => {
      let maxAbs = 0;
      let sumSq = 0;
      let maxMag = 0;
      for (let i = 0; i < actual.length; i++) {
        const d = Math.abs(actual[i]! - expected[i]!);
        if (d > maxAbs) maxAbs = d;
        const m = Math.abs(expected[i]!);
        if (m > maxMag) maxMag = m;
        sumSq += d * d;
      }
      const rms = Math.sqrt(sumSq / actual.length);
      const psnr = rms === 0 ? Number.POSITIVE_INFINITY : 20 * Math.log10(maxMag / rms);
      assert.ok(psnr >= minDb, `${label} PSNR ${psnr.toFixed(2)} dB < ${minDb} dB`);
      assert.ok(maxAbs <= maxErr, `${label} maxAbs ${maxAbs} > ${maxErr}`);
    };
    const cascadeSpecs = [
      { cIdx: 0, h0Base: 0xc00000, hDBase: 0x180000, slBase: 0x280000, L: 180, lam: 1.4 },
      { cIdx: 1, h0Base: 0xe00000, hDBase: 0x300000, slBase: 0x400000, L: 23, lam: 1.35 },
    ];
    for (const cs of cascadeSpecs) {
      const amp = new Float32Array(exp.memory.buffer, cs.h0Base, 65536);
      const ph = new Float32Array(exp.memory.buffer, cs.h0Base + 0x40000, 65536);
      const nf = new Float32Array(exp.memory.buffer, cs.h0Base + 0x80000, 65536);
      const kxn = new Float32Array(exp.memory.buffer, cs.h0Base + 0xc0000, 65536);
      const kzn = new Float32Array(exp.memory.buffer, cs.h0Base + 0x100000, 65536);
      const hRe = new Float64Array(65536);
      const hIm = new Float64Array(65536);
      const dxRe = new Float64Array(65536);
      const dxIm = new Float64Array(65536);
      const dzRe = new Float64Array(65536);
      const dzIm = new Float64Array(65536);
      const t10 = 3.5 * 0.1;
      for (let i = 0; i < 65536; i++) {
        const a = amp[i]!;
        if (a <= 0) continue;
        const cyc = nf[i]! * t10;
        const ang = ph[i]! - (cyc - Math.trunc(cyc)) * 2 * Math.PI;
        const hr = Math.cos(ang) * a;
        const hi = Math.sin(ang) * a;
        hRe[i] = hr; hIm[i] = hi;
        dxRe[i] = -hi * kxn[i]!; dxIm[i] = hr * kxn[i]!;
        dzRe[i] = -hi * kzn[i]!; dzIm[i] = hr * kzn[i]!;
      }
      const H = refIfft2d(hRe, hIm);
      const Dx = refIfft2d(dxRe, dxIm);
      const Dz = refIfft2d(dzRe, dzIm);
      const refHD = new Float64Array(65536 * 4);
      const refSL = new Float64Array(65536 * 2);
      const sh = 128 / cs.L;
      const sd = sh * cs.lam;
      for (let z = 0; z < 256; z++) {
        const zp = ((z + 1) & 255) * 256;
        const zm = ((z - 1) & 255) * 256;
        const row = z * 256;
        for (let x = 0; x < 256; x++) {
          const xp = (x + 1) & 255;
          const xm = (x - 1) & 255;
          const idx = row + x;
          const dhx = (H[row + xp]! - H[row + xm]!) * sh;
          const dhz = (H[zp + x]! - H[zm + x]!) * sh;
          const jxx = (Dx[row + xp]! - Dx[row + xm]!) * sd + 1;
          const ddxz = (Dx[zp + x]! - Dx[zm + x]!) * sd;
          const ddzx = (Dz[row + xp]! - Dz[row + xm]!) * sd;
          const jzz = (Dz[zp + x]! - Dz[zm + x]!) * sd + 1;
          const J = jxx * jzz - ddxz * ddzx;
          const den = Math.max(J, 0.25);
          refSL[idx * 2] = (dhz * ddzx - dhx * jzz) / den;
          refSL[idx * 2 + 1] = (dhx * ddxz - dhz * jxx) / den;
          refHD[idx * 4] = H[idx]!;
          refHD[idx * 4 + 1] = Dx[idx]! * cs.lam;
          refHD[idx * 4 + 2] = Dz[idx]! * cs.lam;
          refHD[idx * 4 + 3] = J;
        }
      }
      checkPsnr(`hD${cs.cIdx}`, new Float32Array(exp.memory.buffer, cs.hDBase, 65536 * 4), refHD, 100, 1e-4);
      checkPsnr(`sl${cs.cIdx}`, new Float32Array(exp.memory.buffer, cs.slBase, 65536 * 2), refSL, 95, 1e-4);
    }

    // Verify block_Hmax / block_Hmin match exact 8x8 reduction of hD0 + 3x3 periodic dilation
    const hD0F = new Float32Array(exp.memory.buffer, 0x180000, 65536 * 4);
    const lastMaxH = new Float32Array(exp.memory.buffer, 0x48500c, 1)[0]!;
    const lastMinH = new Float32Array(exp.memory.buffer, 0x485010, 1)[0]!;
    const rawMax = new Float32Array(1024);
    const rawMin = new Float32Array(1024);
    for (let bz = 0; bz < 32; bz++) {
      for (let bx = 0; bx < 32; bx++) {
        let mx = -80;
        let mn = 80;
        for (let rz = 0; rz < 8; rz++) {
          for (let rx = 0; rx < 8; rx++) {
            const h = hD0F[((bz * 8 + rz) * 256 + (bx * 8 + rx)) * 4]!;
            if (h > mx) mx = h;
            if (h < mn) mn = h;
          }
        }
        rawMax[bz * 32 + bx] = mx;
        rawMin[bz * 32 + bx] = mn;
      }
    }
    const blkMax = new Float32Array(exp.memory.buffer, 0x483000, 1024);
    const blkMin = new Float32Array(exp.memory.buffer, 0x484000, 1024);
    for (let bz = 0; bz < 32; bz++) {
      for (let bx = 0; bx < 32; bx++) {
        let mx = -80;
        let mn = 80;
        for (let dz = -1; dz <= 1; dz++) {
          for (let dx = -1; dx <= 1; dx++) {
            const nb = ((bz + dz) & 31) * 32 + ((bx + dx) & 31);
            if (rawMax[nb]! > mx) mx = rawMax[nb]!;
            if (rawMin[nb]! < mn) mn = rawMin[nb]!;
          }
        }
        const bi = bz * 32 + bx;
        assert.equal(blkMax[bi], Math.fround(Math.fround(mx + lastMaxH) + Math.fround(0.03)), `block_Hmax[${bi}] bit-exact`);
        assert.equal(blkMin[bi], Math.fround(Math.fround(mn + lastMinH) - Math.fround(0.03)), `block_Hmin[${bi}] bit-exact`);
      }
    }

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

    // Regression: COOP/COEP, SharedArrayBuffer, and single-core fallback helpers in index.html
    const canThreadsMatch = /function canUseWasmThreads\(env\)\s*\{[\s\S]*?\n\}/.exec(html);
    const candMatch = /function selectThreadCandidates\(env\)\s*\{[\s\S]*?\n\}/.exec(html);
    assert.ok(canThreadsMatch && candMatch, "canUseWasmThreads and selectThreadCandidates present in index.html");
    const { canUseWasmThreads, selectThreadCandidates } = new Function(
      `"use strict"; ${canThreadsMatch[0]}; ${candMatch[0]}; return { canUseWasmThreads, selectThreadCandidates };`,
    )() as {
      canUseWasmThreads: (env: Record<string, unknown>) => boolean;
      selectThreadCandidates: (env: Record<string, unknown>) => number[];
    };
    const fakeWorker = function () {};
    assert.equal(
      canUseWasmThreads({ crossOriginIsolated: false, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 8 }),
      false,
      "stays single-worker without COOP/COEP crossOriginIsolated",
    );
    assert.deepEqual(
      selectThreadCandidates({ crossOriginIsolated: false, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 8 }),
      [1],
    );
    assert.equal(
      canUseWasmThreads({ crossOriginIsolated: true, SharedArrayBuffer: undefined, Worker: fakeWorker, hardwareConcurrency: 8 }),
      false,
      "stays single-worker without SharedArrayBuffer",
    );
    assert.equal(
      canUseWasmThreads({ crossOriginIsolated: true, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 1 }),
      false,
      "stays single-worker on single-core hosts",
    );
    assert.deepEqual(
      selectThreadCandidates({ crossOriginIsolated: true, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 1 }),
      [1],
    );
    assert.equal(
      canUseWasmThreads({ crossOriginIsolated: true, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 4, threadsParam: "0" }),
      false,
      "honors ?threads=0 opt-out",
    );
    assert.equal(
      canUseWasmThreads({ crossOriginIsolated: true, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 4 }),
      true,
    );
    assert.deepEqual(
      selectThreadCandidates({ crossOriginIsolated: true, SharedArrayBuffer, Worker: fakeWorker, hardwareConcurrency: 4 }),
      [1, 2, 4],
    );
    // Regression: single-load waitForCounter avoids Atomics.waitAsync lost wakeups, and
    // createThreadedRunner rejects on async worker load/init errors so fallback can run.
    assert.ok(
      !html.includes("Atomics.waitAsync(ctrl, 6, Atomics.load(ctrl, 6))"),
      "index.html does not double-load ctrl[6] before Atomics.waitAsync",
    );
    assert.ok(html.includes("w.onerror =") && html.includes("w.onmessageerror =") && html.includes("terminateWorkers()"));
    const workerJs = readFileSync(WORKER_JS_PATH, "utf8");
    assert.ok(workerJs.includes("step_frame_worker") && workerJs.includes("Atomics.wait"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("examples/ocean-wasm ocean-threads passes fmt, lint, validate-wasm, verify-wasm-leaf, race-lint, tune_threads, and multi-worker determinism", async () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-ocean-threads-"));
  const wasmPath = join(dir, "ocean-threads.wasm");
  try {
    const fmt = runCli(["fmt", "--target", "wasm32-browser-threads", "--file", THREADS_HEX_PATH, "--check"]);
    assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

    const lo = runCli(["lint-offsets", "--target", "wasm32-browser-threads", "--file", THREADS_HEX_PATH]);
    assert.equal(lo.status, 0, lo.stdout + lo.stderr);

    const lint = runCli(["lint", "--target", "wasm32-browser-threads", "--file", THREADS_HEX_PATH]);
    assert.equal(lint.status, 0, lint.stdout + lint.stderr);

    const pack = runCli(["pack", "--file", THREADS_HEX_PATH, "--out", wasmPath]);
    assert.equal(pack.status, 0, pack.stdout + pack.stderr);

    const val = runCli([
      "validate-wasm",
      "--wasm",
      wasmPath,
      "--target",
      "wasm32-browser-threads",
      "--require-padded",
      "--json",
    ]);
    assert.equal(val.status, 0, val.stdout + val.stderr);
    const valJson = JSON.parse(val.stdout) as {
      ok: boolean;
      facts?: { definedFuncs: number; usesSimd: boolean; usesSharedMemory: boolean; usesAtomics: boolean; dataSegments: number };
    };
    assert.equal(valJson.ok, true);
    assert.equal(valJson.facts?.definedFuncs, 19);
    assert.equal(valJson.facts?.usesSimd, true);
    assert.equal(valJson.facts?.usesSharedMemory, true);
    assert.equal(valJson.facts?.usesAtomics, true);
    assert.equal(valJson.facts?.dataSegments, 0);

    const ver = runCli([
      "verify-wasm-leaf",
      "--wasm",
      wasmPath,
      "--target",
      "wasm32-browser-threads",
      "--worker-only",
      "--json",
    ]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verJson = JSON.parse(ver.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(verJson.ok, true);
    assert.equal(verJson.code, "verified");
    assert.ok(verJson.message.includes("verified 19 wasm32 function(s)"));

    // Cooperative multi-thread race lint on steady-state concurrent worker execution (clean, 0 conflicts).
    // Pre-seed twiddles_ready=1, spec_ready=[1,1], and cascade L constants so both workers immediately
    // run parallel Loop 1b, atomic barriers, and FFT passes concurrently under --detect-races.
    const planPath = join(dir, "plan2.json");
    writeFileSync(
      planPath,
      JSON.stringify([
        { export: "step_frame_worker", args: ["i32:0", "i32:2", "i32:1080", "i32:1080", "i32:3500", "i32:0"] },
        { export: "step_frame_worker", args: ["i32:1", "i32:2", "i32:1080", "i32:1080", "i32:3500", "i32:0"] },
      ]),
    );
    const rl = runCli([
      "trace",
      "--wasm",
      wasmPath,
      "--thread-plan",
      planPath,
      "--mem-write",
      "0x48506c:01000000",
      "--mem-write",
      "0x485074:0100000001000000",
      "--mem-write",
      "0x485980:00003443",
      "--mem-write",
      "0x4859a0:0000b841",
      "--detect-races",
      "--fuel",
      "500000",
      "--max-steps",
      "2",
      "--json",
    ]);
    const rlJson = JSON.parse(rl.stdout) as {
      ok: boolean;
      status: string;
      workers?: { tid: number; steps: number; trap: string | null }[];
      raceLint?: { status: string; conflicts: unknown[] };
    };
    assert.equal(rlJson.ok, true, rl.stdout + rl.stderr);
    assert.ok(rlJson.status === "completed" || rlJson.status === "out-of-fuel", `unexpected status: ${rlJson.status}`);
    assert.equal(rlJson.workers?.length, 2);
    assert.equal(rlJson.workers?.[0]?.trap, null);
    assert.equal(rlJson.workers?.[1]?.trap, null);
    assert.ok((rlJson.workers?.[0]?.steps ?? 0) > 100_000, "worker 0 executed parallel work");
    assert.ok((rlJson.workers?.[1]?.steps ?? 0) > 100_000, "worker 1 executed parallel work");
    assert.equal(rlJson.raceLint?.status, "clean");
    assert.equal(rlJson.raceLint?.conflicts.length, 0);

    // Committed ocean-threads.wasm matches zero pack of src/wasm32/ocean-threads.hex
    const wasmBytes = readFileSync(wasmPath);
    assert.equal(wasmBytes.length, 8261);
    const committedThr = readFileSync(join(EXAMPLE_DIR, "ocean-threads.wasm"));
    assert.deepEqual(committedThr, wasmBytes, "committed ocean-threads.wasm matches zero pack");

    // Test tune_threads_step: stays at 1 on single-core timings & ties, selects fastest on multi-core
    const mod = new WebAssembly.Module(wasmBytes);
    const tuneMem = new WebAssembly.Memory({ initial: 256, maximum: 256, shared: true });
    const tuneInst = new WebAssembly.Instance(mod, { env: { memory: tuneMem } });
    const tuneExp = tuneInst.exports as {
      tune_threads_step: (statePtr: number, elapsedNs: bigint) => number;
    };
    const TUNE_OFF = 0x4858c0;
    const runTune = (cands: readonly number[], timingsNs: readonly bigint[]): { best: number; done: number } => {
      const u32 = new Uint32Array(tuneMem.buffer, TUNE_OFF, 6 + cands.length);
      u32.fill(0);
      u32[0] = cands.length;
      for (let i = 0; i < cands.length; i++) u32[6 + i] = cands[i]!;
      let last = cands[0]!;
      for (const ns of timingsNs) last = tuneExp.tune_threads_step(TUNE_OFF, ns);
      return { best: last, done: u32[3]! };
    };
    assert.deepEqual(runTune([1, 2, 4], [2_700_000n, 2_860_000n, 3_000_000n]), { best: 1, done: 1 }, "single-core timings pick 1 worker");
    assert.deepEqual(runTune([1, 2, 4], [2_690_000n, 1_760_000n, 1_550_000n]), { best: 4, done: 1 }, "multi-core timings pick 4 workers");
    assert.deepEqual(runTune([1, 2, 4], [2_500_000n, 2_500_000n, 2_500_000n]), { best: 1, done: 1 }, "ties keep fewer workers");
    assert.equal(tuneExp.tune_threads_step(TUNE_OFF + 4, 100n), 0, "misaligned state_ptr returns 0");
    assert.equal(tuneExp.tune_threads_step(16_777_000, 100n), 0, "out-of-bounds state_ptr returns 0");

    // Behavioral test of waitForCounter from index.html: resolves on notify and rejects on worker error
    const htmlSrc = readFileSync(HTML_PATH, "utf8");
    const waitMatch = /async function waitForCounter\([\s\S]*?\n\}/.exec(htmlSrc);
    assert.ok(waitMatch, "waitForCounter helper present in index.html");
    const waitForCounter = new Function(`"use strict"; ${waitMatch[0]}; return waitForCounter;`)() as (
      ctrl: Int32Array,
      index: number,
      target: number,
      abortPromise?: Promise<never>,
      pollMs?: number,
    ) => Promise<void>;
    const testCtrl = new Int32Array(new SharedArrayBuffer(16));
    setTimeout(() => {
      Atomics.store(testCtrl, 0, 2);
      Atomics.notify(testCtrl, 0, 1);
    }, 5);
    await waitForCounter(testCtrl, 0, 2);
    assert.equal(Atomics.load(testCtrl, 0), 2);
    Atomics.store(testCtrl, 0, 0);
    await assert.rejects(
      () => waitForCounter(testCtrl, 0, 2, Promise.reject(new Error("worker load failed"))),
      /worker load failed/,
      "waitForCounter rejects immediately when abortPromise rejects",
    );

    // Multi-worker determinism in real Node worker_threads (W=1, 2, 4) vs single-thread ocean.wasm
    const refBytes = readFileSync(join(EXAMPLE_DIR, "ocean.wasm"));
    const refExp = new WebAssembly.Instance(new WebAssembly.Module(refBytes)).exports as {
      memory: WebAssembly.Memory;
      step_frame: (w: number, h: number, timeMs: number, flags: number) => number;
      buffer_table_ptr: () => number;
    };
    refExp.step_frame(1080, 1080, 3500, 0);
    const refTbl = new Uint32Array(refExp.memory.buffer, refExp.buffer_table_ptr(), 18);
    const refSnaps = Array.from({ length: 9 }, (_, i) =>
      new Uint8Array(refExp.memory.buffer, refTbl[i * 2]!, refTbl[i * 2 + 1]!).slice(),
    );

    const nodeWorkerPath = join(dir, "node-worker.mjs");
    writeFileSync(
      nodeWorkerPath,
      [
        `import { workerData } from "node:worker_threads";`,
        `const { mod, mem, ctrlSab, tid, W } = workerData;`,
        `const { step_frame_worker } = new WebAssembly.Instance(mod, { env: { memory: mem } }).exports;`,
        `const ctrl = new Int32Array(ctrlSab);`,
        `Atomics.add(ctrl, 3, 1); Atomics.notify(ctrl, 3, 1);`,
        `let lastGen = 0;`,
        `while (true) {`,
        `  Atomics.wait(ctrl, 0, lastGen);`,
        `  const g = Atomics.load(ctrl, 0);`,
        `  if (Atomics.load(ctrl, 4) !== 0) break;`,
        `  lastGen = g;`,
        `  step_frame_worker(tid, W, 1080, 1080, Atomics.load(ctrl, 1), Atomics.load(ctrl, 2));`,
        `  if (Atomics.add(ctrl, 3, 1) + 1 === W) Atomics.notify(ctrl, 3, 1);`,
        `}`,
      ].join("\n"),
    );

    for (const W of [1, 2, 4]) {
      const mem = new WebAssembly.Memory({ initial: 256, maximum: 256, shared: true });
      const ctrlSab = new SharedArrayBuffer(32);
      const ctrl = new Int32Array(ctrlSab);
      const workers = Array.from({ length: W }, (_, tid) =>
        new Worker(nodeWorkerPath, { workerData: { mod, mem, ctrlSab, tid, W } }),
      );
      const waitCtrl3 = async (target: number): Promise<void> => {
        for (let cur = Atomics.load(ctrl, 3); cur < target; cur = Atomics.load(ctrl, 3)) {
          const wr = Atomics.waitAsync(ctrl, 3, cur);
          if (wr.async) await wr.value;
        }
      };
      await waitCtrl3(W);
      const runFrame = async (tMs: number): Promise<void> => {
        Atomics.store(ctrl, 3, 0);
        Atomics.store(ctrl, 1, tMs);
        Atomics.store(ctrl, 2, 0);
        Atomics.add(ctrl, 0, 1);
        Atomics.notify(ctrl, 0, W);
        await waitCtrl3(W);
      };
      await runFrame(0);
      const snap0 = Array.from({ length: 9 }, (_, i) =>
        new Uint8Array(mem.buffer, refTbl[i * 2]!, refTbl[i * 2 + 1]!).slice(),
      );
      await runFrame(10000);
      let wrapDiff = 0;
      for (let i = 0; i < 9; i++) {
        const cur = new Uint8Array(mem.buffer, refTbl[i * 2]!, refTbl[i * 2 + 1]!);
        for (let k = 0; k < cur.length; k++) if (cur[k] !== snap0[i]![k]) wrapDiff++;
      }
      assert.equal(wrapDiff, 0, `W=${W} 10s loop wrap is bit-exact`);

      await runFrame(3500);
      let refDiff = 0;
      for (let i = 0; i < 9; i++) {
        const cur = new Uint8Array(mem.buffer, refTbl[i * 2]!, refTbl[i * 2 + 1]!);
        for (let k = 0; k < cur.length; k++) if (cur[k] !== refSnaps[i]![k]) refDiff++;
      }
      assert.equal(refDiff, 0, `W=${W} matches single-threaded ocean.wasm bit-exactly across all 9 GPU buffers`);

      Atomics.store(ctrl, 4, 1);
      Atomics.add(ctrl, 0, 1);
      Atomics.notify(ctrl, 0, W);
      await Promise.all(workers.map((w) => new Promise((res) => w.on("exit", res))));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
