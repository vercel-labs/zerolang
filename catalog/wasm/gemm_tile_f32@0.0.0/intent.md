# wasm/gemm_tile_f32@0.0.0

## Purpose

Compute tiled Fixed SIMD128 `f32` matrix multiplication `C[i, j] = sum_{p=0..k-1} A[i, p] * B[j, p]`
(`A` is `M × K`, `B` is `N × K` transposed layout matching `ggml_mul_mat` and `Conv2D` `im2col × weight`,
`C` is `M × N`) for LLM prefill and image-model `Conv2D` inference.

## Behavior

On each call `gemm_f32(a_ptr, b_ptr, c_ptr, m, n, k)`:

1. If `m == 0 || n == 0`, returns `0` without touching memory.
2. Validates `m, n, k <= 128`, full 64 KiB byte spans for `A`, `B`, `C`, and non-overlap between
   `C` and both `A` and `B`; returns `1` before any write on violation.
3. Computes each `C[i, j]` via 4-wide `f32x4` SIMD dot loop + scalar tail for odd `k` and returns `0`.
