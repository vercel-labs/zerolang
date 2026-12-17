# rast/zbuf_clear@0.0.0 proof card

- Code size: 44 bytes (16 instructions, 2 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: bit-exact float32 fill across counts `0, 1, 2, 3, 4, 5, 7, 16, 1023` including `1.0f`, `0.0f`, and `+inf`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
