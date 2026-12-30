# rng/xorshift64_next@0.0.0

Advances an 8-byte aligned Marsaglia 2003 64-bit xorshift state in-place (`x ^= x << 13; x ^= x >> 7; x ^= x << 17`) and returns the new 64-bit value.

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
