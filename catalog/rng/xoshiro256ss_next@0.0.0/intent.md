# rng/xoshiro256ss_next@0.0.0

Advances a 32-byte aligned Blackman-Vigna xoshiro256** state (`[s0, s1, s2, s3]`) in-place and returns `rotl64(s1 * 5, 7) * 9` (mod `2^64`).

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
