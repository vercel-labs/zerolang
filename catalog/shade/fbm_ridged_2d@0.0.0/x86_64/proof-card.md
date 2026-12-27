# shade/fbm_ridged_2d@0.0.0 proof card

- Code size: 1201 bytes (283 instructions, nested bounded loops up to 8x4 iterations, 80 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches float64 reference oracle and central finite-difference world-space gradients across 300 random parameter combinations.
- Benchmark vs `clang -O3` (100k calls, 6 octaves, Linux x86-64): `310.18 ns/call` vs `219.44 ns/call` (`1.41× slower`).
