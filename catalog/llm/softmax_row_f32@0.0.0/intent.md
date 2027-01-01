# llm/softmax_row_f32

Numerically stable 3-pass row softmax over an `f32` vector (`n: 0..4096`):
1. `m = max_{i=0..n-1} x[i]`
2. `e[i] = exp_f32(x[i] - m)` (Cody-Waite `ln(2)` + magic rounding + deg-7 Horner + 2-stage `2^k`, <= 1 ULP), `sum = sum_i e[i]`
3. `out[i] = e[i] * (1.0f / sum)`

Bit-identical IEEE-754 RNE across `x86_64`, `arm64`, and `wasm32`. Clean-room; returns `status = 0` and preserves all memory outside `[out, out + 4*n)`.
