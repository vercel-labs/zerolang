# shade/sky_atmosphere@0.0.0 proof card

- Code size: 1113 bytes (233 instructions, 0 loops, 0 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max error `4.99e-3` across 500 random infinite-sky and finite-distance aerial-perspective queries (`< 2e-4` relative on sun peak `27.24`).
- Benchmark vs `clang -O3` (1M calls, Linux x86-64): `15.53 ns/call` vs `13.01 ns/call` (`1.19× slower`).
