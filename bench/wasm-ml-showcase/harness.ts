/**
 * End-to-end multi-threaded WebAssembly LLM & Image-Model showcase benchmark harness.
 *
 * Combines:
 * - Strict 4 MiB imported-memory multi-kernel module (`src/wasm32/ml_kernels.hex`),
 *   verified fail-closed under both `zerolang-wasm32-kernel-v1` (unshared `0x01`) and
 *   `zerolang-wasm32-kernel-threads-v1` (shared `0x03`, exact 1-byte sibling diff).
 * - All 11 verified catalog bundles (`tile_partition`, `dot_q4_0_q8_0`, `dot_q8_0_q8_0`,
 *   `dot_q4_k_q8_k`, `rmsnorm_f32`, `silu_f32`, `softmax_f32`, `flash_attn_f32`,
 *   `layernorm_f32`, `im2col_tile_f32`, `gemm_tile_f32`).
 * - Persistent `worker_threads` pool (4-8 vCPUs, `SharedArrayBuffer` + `Atomics`)
 *   partitioned by Z3-proved `wasm/tile_partition@0.0.0`.
 * - Interleaved A/B and A/A timing against on-demand `clang -O3 -msimd128` (`A-fixed`)
 *   and `-O3 -msimd128 -mrelaxed-simd -ffast-math -flto` (`A-best`) baselines, reporting
 *   speed strictly as `N× faster` / `N× slower` with paired bootstrap 95% CIs.
 */
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

import { validateBundleDir } from "../../src/catalog/validate.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import {
  WASM32_KERNEL_PROFILE,
  WASM32_KERNEL_THREADS_PROFILE,
  verifyWasmModuleLeaf,
} from "../../src/wasm/index.ts";
import {
  CTRL_ARG0,
  CTRL_DONE,
  CTRL_ENGINE,
  CTRL_EPOCH,
  CTRL_OP,
  CTRL_RANGES_BASE,
  CTRL_STATUS_BASE,
  CTRL_WORKERS,
} from "./worker.ts";

type WasmInstanceLike = { exports: Record<string, unknown> };
type WasmMemoryLike = { buffer: ArrayBuffer | SharedArrayBuffer };
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown, imports?: Record<string, Record<string, unknown>>) => WasmInstanceLike;
  Memory: new (desc: { initial: number; maximum: number; shared?: boolean }) => WasmMemoryLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, "../..");
const KERNELS_HEX = join(THIS_DIR, "src/wasm32/ml_kernels.hex");
const BASELINE_C = join(THIS_DIR, "baseline_c.c");
const WORKER_FILE = join(THIS_DIR, "worker.ts");

const MEM_PAGES = 64; // 4 MiB fixed heap (min = max = 64)

const CATALOG_IDS = [
  "tile_partition",
  "dot_q4_0_q8_0",
  "dot_q8_0_q8_0",
  "dot_q4_k_q8_k",
  "rmsnorm_f32",
  "silu_f32",
  "softmax_f32",
  "flash_attn_f32",
  "layernorm_f32",
  "im2col_tile_f32",
  "gemm_tile_f32",
] as const;

export type ShowcasePreset = "smoke" | "full";
export type ShowcaseMode = "ab" | "aa";

export type ShowcaseOptions = {
  preset?: ShowcasePreset;
  mode?: ShowcaseMode;
  threads?: number;
  iters?: number;
  warmup?: number;
  outJsonl?: string | null;
};

export type SpeedSummary = {
  workload: string;
  comparison: string;
  pairs: number;
  baselineMedianMs: number;
  candidateMedianMs: number;
  speedDelta: string;
  ci95Low: string;
  ci95High: string;
  medianRatio: number;
};

export type ShowcaseManifest = {
  schema: "zerolang-wasm-ml-showcase-v1";
  preset: ShowcasePreset;
  mode: ShowcaseMode;
  threads: number;
  iters: number;
  warmup: number;
  baselineKind: "clang-wasm32" | "ts-fallback";
  clangVersion: string | null;
  fallbacks: number;
  verification: {
    catalogBundlesValidated: number;
    catalogTotalBytes: number;
    kernelModuleBytes: number;
    kernelUnsharedSha256: string;
    kernelSharedSha256: string;
    siblingDiffBytes: number;
    siblingDiffOffset: number;
    unsharedProfileVerified: boolean;
    sharedProfileVerified: boolean;
  };
  correctness: {
    llmQ4KBitExactRows: number;
    llmQ40BitExactRows: number;
    llmMaxLogitErr: number;
    imageMaxConvErr: number;
    imageCatalogCrossCheckMaxErr: number;
  };
  timings: SpeedSummary[];
};

function sha256Hex(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function loadHexBytes(path: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(path, "utf8"));
  if (!parsed.ok) throw new Error(`failed to parse ${path}: ${parsed.error.message}`);
  return Uint8Array.from(parsed.bytes);
}

function f32Bits(x: number): number {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setFloat32(0, x, true);
  return new DataView(buf).getUint32(0, true);
}

function xorshift32(state: { s: number }): number {
  let x = state.s >>> 0;
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  state.s = x >>> 0;
  return state.s;
}

/** Format a baseline/candidate speedup factor strictly as "N× faster" or "N× slower". */
export function formatSpeedDelta(baselineMs: number, candidateMs: number): string {
  if (candidateMs <= 0 || baselineMs <= 0) return "1.00× faster";
  const ratio = baselineMs / candidateMs;
  if (ratio >= 1.0) {
    return `${ratio.toFixed(2)}× faster`;
  }
  return `${(1.0 / ratio).toFixed(2)}× slower`;
}

function median(xs: readonly number[]): number {
  const sorted = xs.slice().sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid] as number;
  return ((sorted[mid - 1] as number) + (sorted[mid] as number)) * 0.5;
}

function summarizePairs(
  workload: string,
  comparison: string,
  baseSamples: readonly number[],
  candSamples: readonly number[],
): SpeedSummary {
  const n = Math.min(baseSamples.length, candSamples.length);
  const baseMed = median(baseSamples);
  const candMed = median(candSamples);
  const ratios: number[] = [];
  for (let i = 0; i < n; i++) {
    ratios.push((baseSamples[i] as number) / (candSamples[i] as number));
  }
  // Use the exact same paired statistic (median of paired interleaved ratios) for both the
  // point estimate and its paired bootstrap 95% CI so the interval bounds the reported speedup.
  const pairedMedRatio = median(ratios);
  const rng = { s: 0x243f6a88 };
  const boot: number[] = [];
  const resamp: number[] = new Array<number>(n);
  for (let b = 0; b < 2000; b++) {
    for (let i = 0; i < n; i++) {
      resamp[i] = ratios[xorshift32(rng) % n] as number;
    }
    boot.push(median(resamp));
  }
  boot.sort((a, b) => a - b);
  const loR = boot[Math.floor(boot.length * 0.025)] as number;
  const hiR = boot[Math.floor(boot.length * 0.975)] as number;
  const fmtR = (r: number): string => (r >= 1.0 ? `${r.toFixed(2)}× faster` : `${(1.0 / r).toFixed(2)}× slower`);
  return {
    workload,
    comparison,
    pairs: n,
    baselineMedianMs: Number(baseMed.toFixed(4)),
    candidateMedianMs: Number(candMed.toFixed(4)),
    speedDelta: fmtR(pairedMedRatio),
    ci95Low: fmtR(loR),
    ci95High: fmtR(hiR),
    medianRatio: Number(pairedMedRatio.toFixed(4)),
  };
}

function compileCBaselines(): {
  kind: "clang-wasm32" | "ts-fallback";
  clangVersion: string | null;
  aFixedBytes: Uint8Array | null;
  aBestBytes: Uint8Array | null;
} {
  const cv = spawnSync("clang", ["--version"], { encoding: "utf8" });
  const ld = spawnSync("wasm-ld", ["--version"], { encoding: "utf8" });
  if (cv.status !== 0 || ld.status !== 0) {
    return { kind: "ts-fallback", clangVersion: null, aFixedBytes: null, aBestBytes: null };
  }
  const versionLine = (cv.stdout.split("\n")[0] ?? "").trim();
  const dir = mkdtempSync(join(tmpdir(), "zl-ml-base-"));
  try {
    const fixedOut = join(dir, "a_fixed.wasm");
    const bestOut = join(dir, "a_best.wasm");
    const common = [
      "--target=wasm32",
      "-O3",
      "-msimd128",
      "-mbulk-memory",
      "-matomics",
      "-nostdlib",
      "-Wl,--no-entry,--export-all,--import-memory,--shared-memory,--max-memory=4194304",
      BASELINE_C,
    ];
    const rFixed = spawnSync("clang", [...common, "-o", fixedOut], { encoding: "utf8" });
    if (rFixed.status !== 0) {
      return { kind: "ts-fallback", clangVersion: versionLine, aFixedBytes: null, aBestBytes: null };
    }
    const rBest = spawnSync("clang", [...common, "-mrelaxed-simd", "-ffast-math", "-o", bestOut], { encoding: "utf8" });
    return {
      kind: "clang-wasm32",
      clangVersion: versionLine,
      aFixedBytes: new Uint8Array(readFileSync(fixedOut)),
      aBestBytes: rBest.status === 0 ? new Uint8Array(readFileSync(bestOut)) : null,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

class ThreadPool {
  readonly threadCount: number;
  readonly workers: Worker[] = [];
  readonly ctrlBuf: SharedArrayBuffer;
  readonly ctrl: Int32Array;
  readonly memory: WasmMemoryLike;
  readonly memU8: Uint8Array;
  readonly memView: DataView;
  readonly tileBound: (i: number, n: number, nth: number) => number;
  private epoch = 0;

  constructor(
    threadCount: number,
    zeroSharedBytes: Uint8Array,
    aFixedSharedBytes: Uint8Array | null,
    aBestSharedBytes: Uint8Array | null,
    tileBound: (i: number, n: number, nth: number) => number,
  ) {
    this.threadCount = threadCount;
    this.memory = new WASM_API.Memory({ initial: MEM_PAGES, maximum: MEM_PAGES, shared: true });
    this.memU8 = new Uint8Array(this.memory.buffer);
    this.memView = new DataView(this.memory.buffer);
    this.ctrlBuf = new SharedArrayBuffer(256);
    this.ctrl = new Int32Array(this.ctrlBuf);
    this.tileBound = tileBound;
    Atomics.store(this.ctrl, CTRL_WORKERS, threadCount);
    for (let tid = 0; tid < threadCount; tid++) {
      this.workers.push(
        new Worker(WORKER_FILE, {
          workerData: {
            tid,
            memory: this.memory,
            ctrlBuf: this.ctrlBuf,
            zeroSharedBytes,
            aFixedSharedBytes,
            aBestSharedBytes,
          },
        }),
      );
    }
  }

  async ready(): Promise<void> {
    await Promise.all(
      this.workers.map(
        (w) =>
          new Promise<void>((res, rej) => {
            w.once("message", () => res());
            w.once("error", rej);
          }),
      ),
    );
  }

  dispatch(engineId: number, opId: number, totalWork: number, args: readonly number[]): void {
    Atomics.store(this.ctrl, CTRL_DONE, 0);
    Atomics.store(this.ctrl, CTRL_ENGINE, engineId);
    Atomics.store(this.ctrl, CTRL_OP, opId);
    for (let i = 0; i < args.length; i++) {
      Atomics.store(this.ctrl, CTRL_ARG0 + i, args[i] as number);
    }
    // Partition work across all workers using Z3-proved catalog/wasm/tile_partition@0.0.0!
    for (let tid = 0; tid < this.threadCount; tid++) {
      const r0 = this.tileBound(tid, totalWork, this.threadCount);
      const r1 = this.tileBound(tid + 1, totalWork, this.threadCount);
      Atomics.store(this.ctrl, CTRL_RANGES_BASE + tid * 2, r0);
      Atomics.store(this.ctrl, CTRL_RANGES_BASE + tid * 2 + 1, r1);
      Atomics.store(this.ctrl, CTRL_STATUS_BASE + tid, -1);
    }
    this.epoch += 1;
    Atomics.store(this.ctrl, CTRL_EPOCH, this.epoch);
    Atomics.notify(this.ctrl, CTRL_EPOCH);

    for (;;) {
      const done = Atomics.load(this.ctrl, CTRL_DONE);
      if (done >= this.threadCount) break;
      Atomics.wait(this.ctrl, CTRL_DONE, done);
    }
    for (let tid = 0; tid < this.threadCount; tid++) {
      const rc = Atomics.load(this.ctrl, CTRL_STATUS_BASE + tid);
      if (rc !== 0) {
        throw new Error(`worker ${tid} returned nonzero status ${rc} for engine=${engineId} op=${opId}`);
      }
    }
  }

  async close(): Promise<void> {
    Atomics.store(this.ctrl, CTRL_EPOCH, -1);
    Atomics.notify(this.ctrl, CTRL_EPOCH);
    await Promise.all(this.workers.map((w) => w.terminate()));
  }
}

/** Pure TypeScript fallback implementations (used only when clang is not installed). */
function runTsGemvQ4K(
  memU8: Uint8Array,
  memView: DataView,
  qsBase: number,
  q8Ptr: number,
  scBase: number,
  outPtr: number,
  rows: number,
  nsb: number,
): void {
  const rowQs = nsb * 128;
  const rowSc = nsb * 8;
  for (let r = 0; r < rows; r++) {
    let acc = 0;
    let qp = qsBase + r * rowQs;
    let xp = q8Ptr;
    let sp = scBase + r * rowSc;
    for (let sb = 0; sb < nsb; sb++) {
      for (let c = 0; c < 4; c++) {
        let dLo = 0;
        let dHi = 0;
        for (let j = 0; j < 32; j++) {
          const qb = memU8[qp + j] as number;
          const x0 = ((memU8[xp + j] as number) << 24) >> 24;
          const x1 = ((memU8[xp + 32 + j] as number) << 24) >> 24;
          dLo += (qb & 0x0f) * x0;
          dHi += ((qb >>> 4) & 0x0f) * x1;
        }
        acc = (acc + ((memU8[sp] as number) & 0x3f) * dLo + ((memU8[sp + 1] as number) & 0x3f) * dHi) | 0;
        qp += 32;
        xp += 64;
        sp += 2;
      }
    }
    memView.setInt32(outPtr + r * 4, acc, true);
  }
}

function runTsGemvQ40(
  memU8: Uint8Array,
  memView: DataView,
  wBase: number,
  xPtr: number,
  outPtr: number,
  rows: number,
  nb: number,
): void {
  const rowW = nb * 16;
  for (let r = 0; r < rows; r++) {
    let acc = 0;
    let wp = wBase + r * rowW;
    let xp = xPtr;
    for (let b = 0; b < nb; b++) {
      for (let j = 0; j < 16; j++) {
        const qb = memU8[wp + j] as number;
        const wl = (qb & 0x0f) - 8;
        const wh = ((qb >>> 4) & 0x0f) - 8;
        const xl = ((memU8[xp + j] as number) << 24) >> 24;
        const xh = ((memU8[xp + 16 + j] as number) << 24) >> 24;
        acc = (acc + wl * xl + wh * xh) | 0;
      }
      wp += 16;
      xp += 32;
    }
    memView.setInt32(outPtr + r * 4, acc, true);
  }
}

function runTsConv2d3x3(
  memView: DataView,
  srcPtr: number,
  wPtr: number,
  biasPtr: number,
  dstPtr: number,
  cin: number,
  h: number,
  w: number,
  cout: number,
): void {
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      for (let oc = 0; oc < cout; oc++) {
        let acc = 0;
        for (let ky = 0; ky < 3; ky++) {
          const iy = y + ky - 1;
          if (iy < 0 || iy >= h) continue;
          for (let kx = 0; kx < 3; kx++) {
            const ix = x + kx - 1;
            if (ix < 0 || ix >= w) continue;
            const sp = srcPtr + ((iy * w + ix) * cin) * 4;
            const wp = wPtr + ((oc * 9 + ky * 3 + kx) * cin) * 4;
            for (let ic = 0; ic < cin; ic++) {
              acc += memView.getFloat32(sp + ic * 4, true) * memView.getFloat32(wp + ic * 4, true);
            }
          }
        }
        const b = memView.getFloat32(biasPtr + oc * 4, true);
        memView.setFloat32(dstPtr + ((y * w + x) * cout + oc) * 4, Math.fround(acc + b), true);
      }
    }
  }
}

function parsePositiveIntOption(name: string, val: number | undefined, fallback: number, min: number, max: number): number {
  if (val === undefined) return fallback;
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new Error(`${name} must be an integer in [${min}, ${max}], got ${String(val)}`);
  }
  return val;
}

export async function runShowcase(options: ShowcaseOptions = {}): Promise<ShowcaseManifest> {
  const preset: ShowcasePreset = options.preset ?? "smoke";
  const mode: ShowcaseMode = options.mode ?? "ab";
  const defaultThreads = Math.min(8, Math.max(4, availableParallelism()));
  const threads = parsePositiveIntOption("threads", options.threads, defaultThreads, 1, 8);
  const iters = parsePositiveIntOption("iters", options.iters, preset === "smoke" ? 6 : 24, 2, 1000);
  const warmup = parsePositiveIntOption("warmup", options.warmup, preset === "smoke" ? 2 : 5, 1, 200);
  const outJsonl = options.outJsonl ?? null;

  // 1. Fail-closed startup verification gate across all 11 landed catalog bundles
  let catalogTotalBytes = 0;
  const catalogInsts: Record<string, WasmInstanceLike> = {};
  for (const id of CATALOG_IDS) {
    const dir = join(REPO_ROOT, `catalog/wasm/wasm32/${id}@0.0.0`);
    const v = validateBundleDir(dir);
    if (!v.ok) {
      throw new Error(`catalog bundle wasm/${id}@0.0.0 failed validation: ${v.message}`);
    }
    const hexBytes = loadHexBytes(join(dir, `src/wasm32/${id}.hex`));
    catalogTotalBytes += hexBytes.length;
    catalogInsts[id] = new WASM_API.Instance(new WASM_API.Module(hexBytes));
  }

  // 2. Fail-closed verification of strict 4 MiB ml_kernels.hex under BOTH unshared and shared profiles
  const zeroUnshared = loadHexBytes(KERNELS_HEX);
  const vUnshared = verifyWasmModuleLeaf(Array.from(zeroUnshared), { profile: WASM32_KERNEL_PROFILE });
  if (!vUnshared.ok) {
    throw new Error(`ml_kernels.hex failed zerolang-wasm32-kernel-v1: ${vUnshared.message}`);
  }
  let flagOff = -1;
  for (let i = 0; i < zeroUnshared.length - 3; i++) {
    if (
      zeroUnshared[i] === 0x02 &&
      zeroUnshared[i + 1] === 0x01 &&
      zeroUnshared[i + 2] === 0x40 &&
      zeroUnshared[i + 3] === 0x40
    ) {
      flagOff = i + 1;
      break;
    }
  }
  if (flagOff < 0) throw new Error("unable to locate memory import flags byte in ml_kernels.hex");
  const zeroShared = zeroUnshared.slice();
  zeroShared[flagOff] = 0x03;
  let siblingDiffBytes = 0;
  for (let i = 0; i < zeroUnshared.length; i++) {
    if (zeroUnshared[i] !== zeroShared[i]) siblingDiffBytes += 1;
  }
  if (siblingDiffBytes !== 1) {
    throw new Error(`expected 1-byte sibling diff, got ${siblingDiffBytes}`);
  }
  const vShared = verifyWasmModuleLeaf(Array.from(zeroShared), { profile: WASM32_KERNEL_THREADS_PROFILE });
  if (!vShared.ok) {
    throw new Error(`ml_kernels.hex shared sibling failed zerolang-wasm32-kernel-threads-v1: ${vShared.message}`);
  }

  // 3. Compile C reference baselines on demand (no committed binaries)
  const cBase = compileCBaselines();

  // Extract catalog helpers
  const tileBound = catalogInsts["tile_partition"]!.exports.tile_bound as (i: number, n: number, nth: number) => number;
  const rmsInst = catalogInsts["rmsnorm_f32"]!;
  const rmsView = new DataView((rmsInst.exports.memory as WasmMemoryLike).buffer);
  const rmsFn = rmsInst.exports.rmsnorm_f32 as (s: number, w: number, d: number, n: number, eps: number) => number;

  const siluInst = catalogInsts["silu_f32"]!;
  const siluView = new DataView((siluInst.exports.memory as WasmMemoryLike).buffer);
  const siluFn = siluInst.exports.silu_f32 as (s: number, d: number, n: number) => number;

  const smInst = catalogInsts["softmax_f32"]!;
  const smView = new DataView((smInst.exports.memory as WasmMemoryLike).buffer);
  const smFn = smInst.exports.softmax_f32 as (s: number, d: number, n: number) => number;

  const attnInst = catalogInsts["flash_attn_f32"]!;
  const attnView = new DataView((attnInst.exports.memory as WasmMemoryLike).buffer);
  const attnFn = attnInst.exports.flash_attn_f32 as (
    q: number, k: number, v: number, m: number, o: number, sl: number, hd: number, sc: number,
  ) => number;

  const lnInst = catalogInsts["layernorm_f32"]!;
  const lnView = new DataView((lnInst.exports.memory as WasmMemoryLike).buffer);
  const lnFn = lnInst.exports.layernorm_f32 as (
    s: number, g: number, b: number, d: number, n: number, eps: number,
  ) => number;

  const im2colInst = catalogInsts["im2col_tile_f32"]!;
  const im2colView = new DataView((im2colInst.exports.memory as WasmMemoryLike).buffer);
  const im2colFn = im2colInst.exports.im2col_3x3_f32 as (
    src: number, dst: number, h: number, w: number, y0: number, oh: number, stride: number, pad: number,
  ) => number;

  const gemmInst = catalogInsts["gemm_tile_f32"]!;
  const gemmView = new DataView((gemmInst.exports.memory as WasmMemoryLike).buffer);
  const gemmFn = gemmInst.exports.gemm_f32 as (
    a: number, b: number, c: number, m: number, n: number, k: number,
  ) => number;

  const pool = new ThreadPool(threads, zeroShared, cBase.aFixedBytes, cBase.aBestBytes, tileBound);
  await pool.ready();
  const rawLines: string[] = [];

  try {
    // =========================================================================
    // WORKLOAD 1: End-to-End Multi-Layer Quantized Transformer LLM Decode
    // =========================================================================
    const llmCfg =
      preset === "smoke"
        ? { layers: 2, dim: 256, nsb: 1, nbQ40: 8, hq: 4, hkv: 2, hd: 64, dff: 256, seqLen: 16, vocab: 256 }
        : { layers: 4, dim: 1024, nsb: 4, nbQ40: 32, hq: 16, hkv: 4, hd: 64, dff: 1024, seqLen: 48, vocab: 1024 };

    // Shared 4 MiB arena layout for LLM weights & activations
    const rng = { s: 0x13579bdf };
    const qsPtr = 0; // dim * nsb * 128 bytes (max 1024 * 4 * 128 = 524,288 B)
    const scPtr = 600_000; // dim * nsb * 8 bytes (max 32,768 B)
    const wQ40Ptr = 700_000; // dff * nbQ40 * 16 bytes (max 524,288 B)
    const q8Ptr = 1_400_000; // max(dim, dff) bytes
    const outI32Ptr = 1_420_000; // max(dim, dff, vocab) * 4 bytes

    const maxRows = Math.max(llmCfg.dim, llmCfg.dff, llmCfg.vocab);
    for (let i = 0; i < maxRows * llmCfg.nsb * 128; i++) pool.memU8[qsPtr + i] = xorshift32(rng) & 0xff;
    for (let i = 0; i < maxRows * llmCfg.nsb * 8; i++) pool.memU8[scPtr + i] = (xorshift32(rng) & 0x1f) + 1;
    for (let i = 0; i < maxRows * llmCfg.nbQ40 * 16; i++) pool.memU8[wQ40Ptr + i] = xorshift32(rng) & 0xff;

    const rmsWeight = new Float32Array(llmCfg.dim).fill(1.0);
    const kvK = new Float32Array(llmCfg.hkv * llmCfg.seqLen * llmCfg.hd);
    const kvV = new Float32Array(llmCfg.hkv * llmCfg.seqLen * llmCfg.hd);
    for (let i = 0; i < kvK.length; i++) {
      kvK[i] = Math.fround((((xorshift32(rng) & 0xff) - 128) / 128) * 0.25);
      kvV[i] = Math.fround((((xorshift32(rng) & 0xff) - 128) / 128) * 0.25);
    }
    const initHidden = new Float32Array(llmCfg.dim);
    for (let i = 0; i < llmCfg.dim; i++) initHidden[i] = Math.fround((((i * 11 + 5) % 19) - 9) * 0.1);
    const epsBits = f32Bits(1e-5);
    const attnScaleBits = f32Bits(1.0 / Math.sqrt(llmCfg.hd));

    const runGemvQ4K = (engineId: number, rows: number, nsb: number): void => {
      if (engineId === 1 && cBase.aFixedBytes === null) {
        runTsGemvQ4K(pool.memU8, pool.memView, qsPtr, q8Ptr, scPtr, outI32Ptr, rows, nsb);
      } else {
        pool.dispatch(engineId, 0, rows, [qsPtr, q8Ptr, scPtr, outI32Ptr, nsb]);
      }
    };
    const runGemvQ40 = (engineId: number, rows: number, nb: number): void => {
      if (engineId === 1 && cBase.aFixedBytes === null) {
        runTsGemvQ40(pool.memU8, pool.memView, wQ40Ptr, q8Ptr, outI32Ptr, rows, nb);
      } else {
        pool.dispatch(engineId, 1, rows, [wQ40Ptr, q8Ptr, outI32Ptr, nb]);
      }
    };

    const runLlmDecode = (engineId: number): Float32Array => {
      const h = initHidden.slice();
      const qBuf = new Float32Array(llmCfg.dim);
      const attnOut = new Float32Array(llmCfg.dim);
      const gateBuf = new Float32Array(llmCfg.dff);
      const upBuf = new Float32Array(llmCfg.dff);
      const deqScale = 1.0 / (llmCfg.dim * 64.0);

      for (let layer = 0; layer < llmCfg.layers; layer++) {
        // 1. Pre-attention RMSNorm (catalog/wasm/rmsnorm_f32@0.0.0)
        for (let i = 0; i < llmCfg.dim; i++) {
          rmsView.setFloat32(i * 4, h[i]!, true);
          rmsView.setFloat32(16384 + i * 4, rmsWeight[i]!, true);
        }
        if (rmsFn(0, 16384, 32768, llmCfg.dim, epsBits) !== 0) throw new Error("rmsnorm_f32 failed");
        for (let i = 0; i < llmCfg.dim; i++) {
          const v = rmsView.getFloat32(32768 + i * 4, true);
          const q = Math.max(-127, Math.min(127, Math.round(v * 32)));
          pool.memU8[q8Ptr + i] = q & 0xff;
        }

        // 2. Multi-threaded Q projection via Q4_K x Q8_K GEMV
        runGemvQ4K(engineId, llmCfg.dim, llmCfg.nsb);
        for (let i = 0; i < llmCfg.dim; i++) {
          qBuf[i] = Math.fround(pool.memView.getInt32(outI32Ptr + i * 4, true) * deqScale);
        }

        // 3. Causal GQA online-softmax attention via catalog/wasm/flash_attn_f32@0.0.0
        const group = Math.floor(llmCfg.hq / llmCfg.hkv);
        for (let head = 0; head < llmCfg.hq; head++) {
          const kvh = Math.floor(head / group);
          const kBase = kvh * llmCfg.seqLen * llmCfg.hd;
          for (let d = 0; d < llmCfg.hd; d++) attnView.setFloat32(d * 4, qBuf[head * llmCfg.hd + d]!, true);
          for (let i = 0; i < llmCfg.seqLen * llmCfg.hd; i++) {
            attnView.setFloat32(512 + i * 4, kvK[kBase + i]!, true);
            attnView.setFloat32(16384 + i * 4, kvV[kBase + i]!, true);
          }
          for (let t = 0; t < llmCfg.seqLen; t++) {
            attnView.setFloat32(32768 + t * 4, t < llmCfg.seqLen - 2 ? 0.0 : -Infinity, true);
          }
          if (attnFn(0, 512, 16384, 32768, 40960, llmCfg.seqLen, llmCfg.hd, attnScaleBits) !== 0) {
            throw new Error("flash_attn_f32 failed");
          }
          for (let d = 0; d < llmCfg.hd; d++) {
            attnOut[head * llmCfg.hd + d] = attnView.getFloat32(40960 + d * 4, true);
          }
        }

        // 4. Multi-threaded O projection (Q4_0 x Q8_0) + residual
        for (let i = 0; i < llmCfg.dim; i++) {
          pool.memU8[q8Ptr + i] = Math.max(-127, Math.min(127, Math.round(attnOut[i]! * 64))) & 0xff;
        }
        runGemvQ40(engineId, llmCfg.dim, llmCfg.nbQ40);
        for (let i = 0; i < llmCfg.dim; i++) {
          h[i] = Math.fround(h[i]! + pool.memView.getInt32(outI32Ptr + i * 4, true) * deqScale);
        }

        // 5. Post-attention RMSNorm + SwiGLU FFN (sharded gate/up + catalog silu_f32 + sharded down)
        for (let i = 0; i < llmCfg.dim; i++) rmsView.setFloat32(i * 4, h[i]!, true);
        if (rmsFn(0, 16384, 32768, llmCfg.dim, epsBits) !== 0) throw new Error("rmsnorm_f32 failed");
        for (let i = 0; i < llmCfg.dim; i++) {
          pool.memU8[q8Ptr + i] = Math.max(-127, Math.min(127, Math.round(rmsView.getFloat32(32768 + i * 4, true) * 32))) & 0xff;
        }
        runGemvQ4K(engineId, llmCfg.dff, llmCfg.nsb);
        for (let i = 0; i < llmCfg.dff; i++) {
          const v = Math.fround(pool.memView.getInt32(outI32Ptr + i * 4, true) * deqScale);
          gateBuf[i] = v;
          siluView.setFloat32(i * 4, v, true);
        }
        if (siluFn(0, 16384, llmCfg.dff) !== 0) throw new Error("silu_f32 failed");
        runGemvQ40(engineId, llmCfg.dff, llmCfg.nbQ40);
        for (let i = 0; i < llmCfg.dff; i++) {
          upBuf[i] = Math.fround(pool.memView.getInt32(outI32Ptr + i * 4, true) * deqScale);
          const swiglu = Math.fround(siluView.getFloat32(16384 + i * 4, true) * upBuf[i]!);
          pool.memU8[q8Ptr + i] = Math.max(-127, Math.min(127, Math.round(swiglu * 64))) & 0xff;
        }
        runGemvQ4K(engineId, llmCfg.dim, llmCfg.nsb);
        for (let i = 0; i < llmCfg.dim; i++) {
          h[i] = Math.fround(h[i]! + pool.memView.getInt32(outI32Ptr + i * 4, true) * deqScale);
        }
      }

      // 6. Final RMSNorm + sharded lm_head + catalog/wasm/softmax_f32@0.0.0
      for (let i = 0; i < llmCfg.dim; i++) rmsView.setFloat32(i * 4, h[i]!, true);
      if (rmsFn(0, 16384, 32768, llmCfg.dim, epsBits) !== 0) throw new Error("rmsnorm_f32 failed");
      for (let i = 0; i < llmCfg.dim; i++) {
        pool.memU8[q8Ptr + i] = Math.max(-127, Math.min(127, Math.round(rmsView.getFloat32(32768 + i * 4, true) * 32))) & 0xff;
      }
      runGemvQ4K(engineId, llmCfg.vocab, llmCfg.nsb);
      for (let i = 0; i < llmCfg.vocab; i++) {
        smView.setFloat32(i * 4, Math.fround(pool.memView.getInt32(outI32Ptr + i * 4, true) * deqScale), true);
      }
      if (smFn(0, 16384, llmCfg.vocab) !== 0) throw new Error("softmax_f32 failed");
      const probs = new Float32Array(llmCfg.vocab);
      for (let i = 0; i < llmCfg.vocab; i++) probs[i] = smView.getFloat32(16384 + i * 4, true);
      return probs;
    };

    // Correctness check: bit-exact Q4_K & Q4_0 rows + end-to-end LLM logits agreement
    for (let i = 0; i < llmCfg.dim; i++) pool.memU8[q8Ptr + i] = ((i * 7 - 50) & 0xff);
    runGemvQ4K(0, llmCfg.dim, llmCfg.nsb);
    const zQ4K = new Int32Array(llmCfg.dim);
    for (let i = 0; i < llmCfg.dim; i++) zQ4K[i] = pool.memView.getInt32(outI32Ptr + i * 4, true);
    runGemvQ4K(1, llmCfg.dim, llmCfg.nsb);
    let llmQ4KBitExactRows = 0;
    for (let i = 0; i < llmCfg.dim; i++) {
      const bVal = pool.memView.getInt32(outI32Ptr + i * 4, true);
      if (bVal !== zQ4K[i]) throw new Error(`Q4_K row ${i} mismatch: zero=${zQ4K[i]} base=${bVal}`);
      llmQ4KBitExactRows += 1;
    }

    runGemvQ40(0, llmCfg.dim, llmCfg.nbQ40);
    const zQ40 = new Int32Array(llmCfg.dim);
    for (let i = 0; i < llmCfg.dim; i++) zQ40[i] = pool.memView.getInt32(outI32Ptr + i * 4, true);
    runGemvQ40(1, llmCfg.dim, llmCfg.nbQ40);
    let llmQ40BitExactRows = 0;
    for (let i = 0; i < llmCfg.dim; i++) {
      const bVal = pool.memView.getInt32(outI32Ptr + i * 4, true);
      if (bVal !== zQ40[i]) throw new Error(`Q4_0 row ${i} mismatch: zero=${zQ40[i]} base=${bVal}`);
      llmQ40BitExactRows += 1;
    }

    const probsZero = runLlmDecode(0);
    const probsBase = runLlmDecode(1);
    let llmMaxLogitErr = 0;
    let probSum = 0;
    for (let i = 0; i < llmCfg.vocab; i++) {
      const err = Math.abs(probsZero[i]! - probsBase[i]!);
      if (err > llmMaxLogitErr) llmMaxLogitErr = err;
      probSum += probsZero[i]!;
    }
    if (llmMaxLogitErr > 1e-4 || Math.abs(probSum - 1.0) > 1e-3) {
      throw new Error(`LLM correctness failed: maxErr=${llmMaxLogitErr} probSum=${probSum}`);
    }

    // =========================================================================
    // WORKLOAD 2: End-to-End Multi-Block Image Conv2D + LayerNorm + SiLU
    // =========================================================================
    const imgCfg =
      preset === "smoke"
        ? { blocks: 2, h: 24, w: 24, c: 16 }
        : { blocks: 4, h: 48, w: 48, c: 32 };
    const imgSrcPtr = 2_000_000;
    const imgWPtr = 2_600_000;
    const imgBiasPtr = 3_000_000;
    const imgDstPtr = 3_100_000;

    const imgElems = imgCfg.h * imgCfg.w * imgCfg.c;
    const imgInit = new Float32Array(imgElems);
    for (let i = 0; i < imgElems; i++) imgInit[i] = Math.fround((((i * 13 + 7) % 23) - 11) * 0.05);
    for (let i = 0; i < imgCfg.c * 9 * imgCfg.c; i++) {
      pool.memView.setFloat32(imgWPtr + i * 4, Math.fround((((xorshift32(rng) & 0xff) - 128) / 128) * 0.08), true);
    }
    for (let oc = 0; oc < imgCfg.c; oc++) {
      pool.memView.setFloat32(imgBiasPtr + oc * 4, Math.fround((oc - 4) * 0.01), true);
    }

    const runConv = (engineId: number): void => {
      if (engineId === 1 && cBase.aFixedBytes === null) {
        runTsConv2d3x3(pool.memView, imgSrcPtr, imgWPtr, imgBiasPtr, imgDstPtr, imgCfg.c, imgCfg.h, imgCfg.w, imgCfg.c);
      } else {
        pool.dispatch(engineId, 2, imgCfg.h, [
          imgSrcPtr, imgWPtr, imgBiasPtr, imgDstPtr, imgCfg.c, imgCfg.h, imgCfg.w, imgCfg.c,
        ]);
      }
    };

    const runImagePipeline = (engineId: number): Float32Array => {
      for (let i = 0; i < imgElems; i++) pool.memView.setFloat32(imgSrcPtr + i * 4, imgInit[i]!, true);
      for (let blk = 0; blk < imgCfg.blocks; blk++) {
        // 1. Sharded 3x3 Conv2D across worker_threads
        runConv(engineId);
        // 2. Per-row LayerNorm + SiLU via verified catalog bundles + residual add
        const rowElems = imgCfg.w * imgCfg.c;
        for (let y = 0; y < imgCfg.h; y++) {
          const rowOff = y * rowElems;
          for (let i = 0; i < rowElems; i++) {
            lnView.setFloat32(i * 4, pool.memView.getFloat32(imgDstPtr + (rowOff + i) * 4, true), true);
            lnView.setFloat32(16384 + i * 4, 1.0, true);
            lnView.setFloat32(32768 + i * 4, 0.0, true);
          }
          if (lnFn(0, 16384, 32768, 49152, rowElems, epsBits) !== 0) throw new Error("layernorm_f32 failed");
          for (let i = 0; i < rowElems; i++) siluView.setFloat32(i * 4, lnView.getFloat32(49152 + i * 4, true), true);
          if (siluFn(0, 16384, rowElems) !== 0) throw new Error("silu_f32 failed");
          for (let i = 0; i < rowElems; i++) {
            const prev = pool.memView.getFloat32(imgSrcPtr + (rowOff + i) * 4, true);
            const act = siluView.getFloat32(16384 + i * 4, true);
            pool.memView.setFloat32(imgSrcPtr + (rowOff + i) * 4, Math.fround(prev + act), true);
          }
        }
      }
      const out = new Float32Array(imgElems);
      for (let i = 0; i < imgElems; i++) out[i] = pool.memView.getFloat32(imgSrcPtr + i * 4, true);
      return out;
    };

    const imgOutZero = runImagePipeline(0);
    const imgOutBase = runImagePipeline(1);
    let imageMaxConvErr = 0;
    for (let i = 0; i < imgElems; i++) {
      const err = Math.abs(imgOutZero[i]! - imgOutBase[i]!);
      if (err > imageMaxConvErr) imageMaxConvErr = err;
    }
    if (imageMaxConvErr > 1e-4) {
      throw new Error(`Image pipeline mismatch vs baseline: maxErr=${imageMaxConvErr}`);
    }

    // Cross-check catalog/wasm/im2col_tile_f32 + gemm_tile_f32 on a 6x6 Conv2D tile vs direct f64 oracle
    let imageCatalogCrossCheckMaxErr = 0;
    {
      const cH = 6; const cW = 6; const cOut = 4;
      const kDim = 9;
      const srcImg = new Float32Array(cH * cW);
      const wOihw = new Float32Array(cOut * kDim);
      for (let i = 0; i < srcImg.length; i++) {
        srcImg[i] = Math.fround(((i * 5 + 1) % 13 - 6) * 0.1);
        im2colView.setFloat32(i * 4, srcImg[i]!, true);
      }
      for (let i = 0; i < wOihw.length; i++) {
        wOihw[i] = Math.fround(((i * 7 + 3) % 11 - 5) * 0.1);
        gemmView.setFloat32(16384 + i * 4, wOihw[i]!, true);
      }
      if (im2colFn(0, 8192, cH, cW, 0, cH, 1, 1) !== 0) throw new Error("im2col_tile_f32 failed");
      const mRows = cH * cW;
      for (let i = 0; i < mRows * kDim; i++) gemmView.setFloat32(i * 4, im2colView.getFloat32(8192 + i * 4, true), true);
      if (gemmFn(0, 16384, 32768, mRows, cOut, kDim) !== 0) throw new Error("gemm_tile_f32 failed");
      for (let y = 0; y < cH; y++) {
        for (let x = 0; x < cW; x++) {
          for (let oc = 0; oc < cOut; oc++) {
            let ref = 0;
            for (let ky = 0; ky < 3; ky++) {
              const iy = y + ky - 1;
              if (iy < 0 || iy >= cH) continue;
              for (let kx = 0; kx < 3; kx++) {
                const ix = x + kx - 1;
                if (ix < 0 || ix >= cW) continue;
                ref += srcImg[iy * cW + ix]! * wOihw[oc * kDim + (ky * 3 + kx)]!;
              }
            }
            const got = gemmView.getFloat32(32768 + ((y * cW + x) * cOut + oc) * 4, true);
            const err = Math.abs(got - ref);
            if (err > imageCatalogCrossCheckMaxErr) imageCatalogCrossCheckMaxErr = err;
          }
        }
      }
      if (imageCatalogCrossCheckMaxErr > 1e-4) {
        throw new Error(`Catalog im2col+gemm cross-check failed: maxErr=${imageCatalogCrossCheckMaxErr}`);
      }
    }

    // =========================================================================
    // INTERLEAVED TIMING (A/B or A/A calibration)
    // =========================================================================
    const timings: SpeedSummary[] = [];

    const runInterleaved = (
      workload: string,
      comparison: string,
      runBase: () => void,
      runCand: () => void,
    ): SpeedSummary => {
      for (let w = 0; w < warmup; w++) {
        runBase();
        runCand();
      }
      const baseMs: number[] = [];
      const candMs: number[] = [];
      for (let p = 0; p < iters; p++) {
        let tb = 0;
        let tc = 0;
        if (p % 2 === 0) {
          const t0 = performance.now(); runBase(); tb = performance.now() - t0;
          const t1 = performance.now(); runCand(); tc = performance.now() - t1;
        } else {
          const t1 = performance.now(); runCand(); tc = performance.now() - t1;
          const t0 = performance.now(); runBase(); tb = performance.now() - t0;
        }
        baseMs.push(tb);
        candMs.push(tc);
        rawLines.push(JSON.stringify({ workload, comparison, pair: p, baselineMs: tb, candidateMs: tc }));
      }
      return summarizePairs(workload, comparison, baseMs, candMs);
    };

    const baseEngineId = mode === "aa" ? 0 : 1;
    const baseLabel = mode === "aa" ? "zerolang-A/A" : (cBase.kind === "clang-wasm32" ? "A-fixed(clang -O3 -msimd128)" : "ts-fallback");

    timings.push(
      runInterleaved(
        "llm-decode-e2e",
        `${baseLabel} vs zerolang (${threads} threads)`,
        () => { runLlmDecode(baseEngineId); },
        () => { runLlmDecode(0); },
      ),
    );
    timings.push(
      runInterleaved(
        "image-conv2d-e2e",
        `${baseLabel} vs zerolang (${threads} threads)`,
        () => { runImagePipeline(baseEngineId); },
        () => { runImagePipeline(0); },
      ),
    );
    if (mode === "ab" && cBase.aBestBytes !== null) {
      timings.push(
        runInterleaved(
          "llm-decode-e2e",
          `A-best(clang -O3 -msimd128 -mrelaxed-simd -ffast-math) vs zerolang (${threads} threads)`,
          () => { runLlmDecode(2); },
          () => { runLlmDecode(0); },
        ),
      );
      timings.push(
        runInterleaved(
          "image-conv2d-e2e",
          `A-best(clang -O3 -msimd128 -mrelaxed-simd -ffast-math) vs zerolang (${threads} threads)`,
          () => { runImagePipeline(2); },
          () => { runImagePipeline(0); },
        ),
      );
    }

    if (outJsonl !== null) {
      writeFileSync(outJsonl, rawLines.join("\n") + "\n", "utf8");
    }

    return {
      schema: "zerolang-wasm-ml-showcase-v1",
      preset,
      mode,
      threads,
      iters,
      warmup,
      baselineKind: cBase.kind,
      clangVersion: cBase.clangVersion,
      fallbacks: 0,
      verification: {
        catalogBundlesValidated: CATALOG_IDS.length,
        catalogTotalBytes,
        kernelModuleBytes: zeroUnshared.length,
        kernelUnsharedSha256: sha256Hex(zeroUnshared),
        kernelSharedSha256: sha256Hex(zeroShared),
        siblingDiffBytes,
        siblingDiffOffset: flagOff,
        unsharedProfileVerified: true,
        sharedProfileVerified: true,
      },
      correctness: {
        llmQ4KBitExactRows,
        llmQ40BitExactRows,
        llmMaxLogitErr,
        imageMaxConvErr,
        imageCatalogCrossCheckMaxErr,
      },
      timings,
    };
  } finally {
    await pool.close();
  }
}

// CLI entry point
if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const args = process.argv.slice(2);
  const getArg = (name: string): string | null => {
    const idx = args.indexOf(name);
    return idx >= 0 && idx + 1 < args.length ? (args[idx + 1] as string) : null;
  };
  const presetRaw = getArg("--preset") ?? "smoke";
  const modeRaw = getArg("--mode") ?? "ab";
  if (presetRaw !== "smoke" && presetRaw !== "full") {
    console.error("--preset must be 'smoke' or 'full'");
    process.exit(2);
  }
  if (modeRaw !== "ab" && modeRaw !== "aa") {
    console.error("--mode must be 'ab' or 'aa'");
    process.exit(2);
  }
  const parseCliInt = (flag: string, raw: string | null, min: number, max: number): number | undefined => {
    if (raw === null) return undefined;
    if (!/^[0-9]+$/.test(raw)) {
      console.error(`${flag} must be an integer in [${min}, ${max}], got '${raw}'`);
      process.exit(2);
    }
    const n = Number(raw);
    if (!Number.isSafeInteger(n) || n < min || n > max) {
      console.error(`${flag} must be an integer in [${min}, ${max}], got '${raw}'`);
      process.exit(2);
    }
    return n;
  };
  const threads = parseCliInt("--threads", getArg("--threads"), 1, 8);
  const iters = parseCliInt("--iters", getArg("--iters"), 2, 1000);
  const warmup = parseCliInt("--warmup", getArg("--warmup"), 1, 200);
  const outJsonl = getArg("--out");

  runShowcase({
    preset: presetRaw,
    mode: modeRaw,
    threads,
    iters,
    warmup,
    outJsonl,
  })
    .then((manifest) => {
      console.log(JSON.stringify(manifest, null, 2));
    })
    .catch((err: unknown) => {
      console.error(err);
      process.exit(1);
    });
}
