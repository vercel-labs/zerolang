# shade/noise_grad_2d@0.0.0 proof card

- Code size: 574 bytes (144 instructions, 1 bounded 4-corner loop, 0 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max value error `1.03e-5`, max analytical gradient error `3.44e-5`, and finite-difference agreement `< 4.0e-3` across 500 random points.
- Benchmark vs `clang -O3` (500k calls, Linux x86-64): `35.49 ns/call` vs `25.38 ns/call` (`1.40× slower`).
