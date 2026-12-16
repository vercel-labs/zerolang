# rng/sobol_2d@0.0.0 proof card

- Code size: 124 bytes (32 instructions, 1 bounded 32-iteration loop, 0 stack bytes) plus 256 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: 64 samples produce exact 16/16/16/16 quadrant stratification in `[0, 1)^2`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
