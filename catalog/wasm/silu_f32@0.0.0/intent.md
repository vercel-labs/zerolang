# wasm/silu_f32@0.0.0

## Purpose

Compute `SiLU(x) = x / (1 + exp(-x))` over an `f32` tensor slice using Fixed SIMD128 with an
inlined degree-4 minimax `exp2` polynomial (`max rel error < 1e-6`), supporting exact in-place
aliasing (`dst == src`) and arbitrary odd lengths.

## Behavior

On each call `silu_f32(src, dst, n)`:

1. If `n == 0`, returns `0` without touching memory.
2. Validates `n <= 8192`, `src + n*4 <= 65536`, `dst + n*4 <= 65536`, and rejects partial overlap
   (`dst != src && dst < src + n*4 && src < dst + n*4`), returning `1` before any write.
3. Processes 4-wide `f32x4` vectors and any remaining 1..3 scalar elements, clamping `-x * log2(e)`
   to `[-126, 88]` so extreme magnitudes never trap or overflow the IEEE-754 exponent shift.
4. Returns `0`.
