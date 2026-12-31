# llm/gemm_tile_4x4_f32@0.0.0

4-wide SIMD 4x4 `f32` GEMM micro-tile (`C[4x4] += A[4xk] * B[kx4]`, two-rounding IEEE-754 RNE).

- `a`: `k` packed 4-element column vectors of `A` (`16 * k` bytes, `0 <= k <= 256`).
- `b`: `k` packed 4-element row vectors of `B` (`16 * k` bytes).
- `c`: 64-byte row-major 4x4 `f32` accumulator tile (disjoint from `a` and `b`). Returns `status = 0`.
