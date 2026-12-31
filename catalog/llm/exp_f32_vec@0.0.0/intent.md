# llm/exp_f32_vec@0.0.0

4-wide SIMD vectorized `exp_f32` (`dst[i] = exp(src[i])` for `0 <= i < 4 * n_vecs`) using Cody-Waite `ln(2)` range reduction, IEEE-754 magic rounding (`1.5 * 2^23`), a degree-7 Horner polynomial on `[-ln(2)/2, +ln(2)/2]`, and 2-stage `2^k` scaling.

- `src`: `n_vecs` 4-element `f32` input vectors (`16 * n_vecs` bytes, `0 <= n_vecs <= 1024`).
- `dst`: `n_vecs` 4-element `f32` output vectors (`16 * n_vecs` bytes, disjoint from `src`). Returns `status = 0`.
- Achieves <= 1 ULP across the full finite `f32` range `[-104, +89]` (normals and subnormals), exact `exp(±0) = 1.0f`, exact underflow `+0.0f`, and exact overflow `+Inf`.
