# llm/silu_f32

SiLU / Swish elementwise activation over an `f32` vector (`n: 0..4096`): `out[i] = x[i] / (1.0f + exp_f32(-x[i]))`, using our <= 1 ULP Cody-Waite + deg-7 Horner + 2-stage `2^k` `exp_f32`.

Bit-identical IEEE-754 RNE across `x86_64`, `arm64`, and `wasm32`. Clean-room; returns `status = 0` and preserves all memory outside `[out, out + 4*n)`.
