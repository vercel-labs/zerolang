# rng/pcg32@0.0.0

Advances a 16-byte PCG-XSH-RR state `(uint64 state, uint64 inc)` at `rdi`, returning the 32-bit output in `eax` and a uniform float32 in `[0, 1)` in `xmm0`.
