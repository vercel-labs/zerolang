# rng/pcg32@0.0.0

## x86_64

Advances a 16-byte PCG-XSH-RR state `(uint64 state, uint64 inc)` at `rdi`, returning the 32-bit output in `eax` and a uniform float32 in `[0, 1)` in `xmm0`.

## arm64

Advances a 16-byte PCG-XSH-RR state `(uint64 state, uint64 inc)` at `x0`, returning the 32-bit output in `w0` and a uniform float32 in `[0, 1)` in `s0` (and its IEEE-754 bits in `w1`).
