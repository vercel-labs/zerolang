# math/pow_f32@0.0.0 proof card

- Code size: 234 bytes (61 instructions, 0 loops, 0 stack bytes) plus 64 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max relative error `3.40e-6` across 400+ random pairs and sRGB transfer points.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
