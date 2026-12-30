# rng/splitmix64_mix@0.0.0

Pure stateless SplitMix64 64-bit avalanche bit-mixer (`z = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9; z = (z ^ (z >> 27)) * 0x94d049bb133111eb; return z ^ (z >> 31)`), ideal for seeding multi-word PRNG states from a single 64-bit seed.

- Pure, straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
