# rng/pcg32_setseq@0.0.0

Initializes a 16-byte aligned PCG32 state descriptor (`[state: u64, inc: u64]`) with `state[0] = initstate` and `state[8] = (initseq << 1) | 1` (guaranteeing an odd stream increment), returning `0`.

- Straight-line, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
