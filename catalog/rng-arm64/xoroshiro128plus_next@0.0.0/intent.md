# rng-arm64/xoroshiro128plus_next@0.0.0

Advances a 16-byte aligned Blackman-Vigna xoroshiro128+ state (`[s0, s1]`) in-place and returns `s0 + s1` (mod `2^64`).

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
