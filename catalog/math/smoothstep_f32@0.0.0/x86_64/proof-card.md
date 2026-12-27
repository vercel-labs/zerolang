# math/smoothstep_f32@0.0.0 proof card

- Code size: 84 bytes (24 instructions, 0 loops, 0 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max absolute error `4.21e-7` across 2,007 ascending, descending, clamped, and degenerate inputs.
- Benchmark vs `clang -O3` (2M calls, Linux x86-64): `2.62 ns/call` vs `2.66 ns/call` (`1.01× faster`).
