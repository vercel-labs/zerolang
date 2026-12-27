# wasm/layernorm_f32@0.0.0

## Purpose

Compute numerically stable 3-pass `LayerNorm(x, gamma, beta, eps)_i = ((x_i - mean) / sqrt(var + eps)) * gamma_i + beta_i`
over an `f32` vector using Fixed SIMD128, supporting exact in-place aliasing (`dst == src`), odd
lengths, and a fail-closed strictly positive finite `eps` guard.

## Behavior

On each call `layernorm_f32(src, gamma, beta, dst, n, eps_bits)`:

1. If `n == 0`, returns `0` without touching memory.
2. Validates `n <= 8192`, strictly positive finite `eps_bits`, full 64 KiB byte spans for all four
   buffers, exact `dst == src` or disjoint from `src`, and non-overlap with `gamma` and `beta`;
   returns `1` before any write on violation.
3. Computes `mean = sum(x) / n`, `var = sum((x - mean)^2) / n`, `inv_std = 1 / sqrt(var + eps)`,
   and stores `(x - mean) * inv_std * gamma + beta` via `f32x4` SIMD + scalar tail.
4. Returns `0`.
