# llm/rope_f32

Rotary Position Embedding (RoPE) pairwise rotation over `n_pairs` (`0..2048`) interleaved `f32` pairs:
`out[2i] = x[2i]*cos[i] - x[2i+1]*sin[i]`, `out[2i+1] = x[2i]*sin[i] + x[2i+1]*cos[i]`, where `cos_sin` stores interleaved `(cos[i], sin[i])`.

Two-rounding IEEE-754 RNE scalar arithmetic, bit-identical across `x86_64`, `arm64`, and `wasm32`.
Clean-room implementation; returns `status = 0` and preserves all memory outside `[out, out + 8*n_pairs)`.
