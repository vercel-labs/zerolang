# rng/uniform_lemire_lo32@0.0.0

Computes the lower 32 bits `((rand_u32 & 0xffffffff) * (bound & 0xffffffff)) & 0xffffffff` of Lemire's fast unbiased 32-bit bounded-range product (used for the rejection check `lo < (-bound) % bound`).

- Pure, straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
