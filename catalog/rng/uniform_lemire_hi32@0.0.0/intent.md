# rng/uniform_lemire_hi32@0.0.0

Computes the upper 32 bits `((rand_u32 & 0xffffffff) * (bound & 0xffffffff)) >> 32` of Lemire's fast unbiased 32-bit bounded-range product (guaranteed `< bound` when `bound > 0`, `0` when `bound == 0`).

- Pure, straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
