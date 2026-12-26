# wasm/rmsnorm_f32@0.0.0

## Purpose

Compute 2-pass `RMSNorm(x, w, eps)_i = (x_i / sqrt(mean(x^2) + eps)) * w_i` over an `f32` vector
using Fixed SIMD128, supporting exact in-place aliasing (`dst == src`), odd lengths, and a
fail-closed positive finite `eps` guard.

## Behavior

On each call `rmsnorm_f32(src, w, dst, n, eps_bits)`:

1. If `n == 0`, returns `0` without touching memory.
2. Validates `n <= 8192`, `eps_bits` encodes a strictly positive finite `f32` (not `0`, negative,
   `Inf`, or `NaN`), full byte spans fit in 65536 bytes, `dst` does not overlap `w`, and `dst`
   either equals `src` (in-place) or is disjoint from `src`; returns `1` before any write on
   violation.
3. Pass 1 computes `sum(x^2)` via `f32x4` SIMD + scalar tail and `inv_rms = 1 / sqrt(sum/n + eps)`.
4. Pass 2 stores `x * inv_rms * w` into `dst` via `f32x4` SIMD + scalar tail and returns `0`.
