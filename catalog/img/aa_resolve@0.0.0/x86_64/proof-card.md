# img/aa_resolve@0.0.0 proof card

- Code size: 203 bytes (73 instructions, 4 loops, 48 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches exact `scale x scale` RGBA32F box resolve within `1e-5` across `2x2` and `4x4` SSAA images and zero-size guards.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
