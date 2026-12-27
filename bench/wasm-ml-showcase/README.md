# WebAssembly LLM and Image-Model Showcase Benchmark Harness

End-to-end multi-threaded WebAssembly inference benchmark harness combining:

1. **Multi-layer quantized Transformer LLM decode** (`Q4_K × Q8_K` and `Q4_0 × Q8_0` sharded GEMV +
   `catalog/wasm/rmsnorm_f32@0.0.0` + `catalog/wasm/flash_attn_f32@0.0.0` causal GQA attention +
   `catalog/wasm/silu_f32@0.0.0` SwiGLU + `catalog/wasm/softmax_f32@0.0.0`), and
2. **Multi-block residual Conv2D image pipeline** (sharded `3×3` `f32x4` Conv2D +
   `catalog/wasm/layernorm_f32@0.0.0` + `catalog/wasm/silu_f32@0.0.0`, cross-checked against
   `catalog/wasm/im2col_tile_f32@0.0.0` + `catalog/wasm/gemm_tile_f32@0.0.0` and a direct `f64`
   Conv2D oracle).

## Verification Gate

At startup, `harness.ts` fails closed unless:

- All 11 catalog bundles validate via `validateBundleDir`.
- `src/wasm32/ml_kernels.hex` passes `verifyWasmModuleLeaf` under `zerolang-wasm32-kernel-v1`
  (unshared imported `env.memory`, `min = max = 64` pages = 4 MiB).
- Flipping the single memory-import flags byte (`0x01 -> 0x03` at offset `0x3d`) passes
  `verifyWasmModuleLeaf` under `zerolang-wasm32-kernel-threads-v1` with an exact 1-byte sibling
  diff.
- Every worker slice `[start, end)` is computed by the Z3-proved `catalog/wasm/tile_partition@0.0.0`
  bundle.

## Usage

```sh
# Fast 4-thread smoke verification (interleaved A/B against clang -O3 -msimd128)
node bench/wasm-ml-showcase/harness.ts --preset smoke --mode ab --threads 4 --iters 6 --warmup 2

# Quiet-window A/A calibration on a 4-8 vCPU host (certifies noise floor before publishable runs)
node bench/wasm-ml-showcase/harness.ts --preset full --mode aa --threads 8 --iters 30 --warmup 6 --out /tmp/ml-aa.jsonl

# Quiet-window interleaved A/B run (A-fixed and A-best vs zerolang)
node bench/wasm-ml-showcase/harness.ts --preset full --mode ab --threads 8 --iters 30 --warmup 6 --out /tmp/ml-ab.jsonl
```

When `clang` (`--target=wasm32`) and `wasm-ld` are on `PATH`, `baseline_c.c` is compiled on demand
into a temporary directory (`A-fixed`: `-O3 -msimd128`; `A-best`: `-O3 -msimd128 -mrelaxed-simd -ffast-math -flto`)
and removed on exit; no compiled `.wasm` binaries are committed to the repository. Speed deltas are
reported strictly as `N× faster` or `N× slower` with paired bootstrap 95% confidence intervals.
