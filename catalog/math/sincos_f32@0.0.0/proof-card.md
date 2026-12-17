# math/sincos_f32@0.0.0 proof card

- Code size: 179 bytes (46 instructions, 0 loops, 0 stack bytes) plus 64 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max absolute error `3.08e-7` across `[-1000, 1000]` against Python `math.sin`/`math.cos`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
