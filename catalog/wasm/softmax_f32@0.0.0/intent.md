# wasm/softmax_f32@0.0.0

## Purpose

Compute numerically stable 3-pass `softmax(x)_i = exp(x_i - max(x)) / sum(exp(x_j - max(x)))`
over an `f32` row using Fixed SIMD128 with an inlined degree-4 minimax `exp2`, supporting exact
in-place aliasing (`dst == src`), odd lengths, and deterministic `0.0` output (zero `NaN`) on
all-masked `-Inf` rows.

## Behavior

On each call `softmax_f32(src, dst, n)`:

1. If `n == 0`, returns `0` without touching memory.
2. Validates `n <= 8192`, `src + n*4 <= 65536`, `dst + n*4 <= 65536`, and rejects partial overlap
   (`dst != src && dst < src + n*4 && src < dst + n*4`), returning `1` before any write.
3. Pass 1 computes row maximum `m`. If `m == -Inf` (all-masked row), fills `dst[0..n-1]` with
   deterministic `0.0f` and returns `0`.
4. Pass 2 computes `exp2_minimax((x_i - m) * log2(e))` (masking inputs `<= -126.0` to exact `0.0`)
   into `dst` and accumulates `sum`.
5. Pass 3 scales `dst[0..n-1]` by `1.0 / sum` via `f32x4` SIMD + scalar tail and returns `0`.
