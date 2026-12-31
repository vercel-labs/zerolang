# llm/swiglu_f32

Fused SwiGLU MLP gate activation over `f32` vectors (`n: 0..4096`): `out[i] = (gate[i] / (1.0f + exp_f32(-gate[i]))) * up[i]`.

Bit-identical IEEE-754 RNE across `x86_64`, `arm64`, and `wasm32`. Clean-room; returns `status = 0` and preserves all memory outside `[out, out + 4*n)`.
