# rng/sample_disk@0.0.0 proof card

- Code size: 185 bytes (53 instructions, 0 loops, 0 stack bytes) plus 96 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: center `(0.5, 0.5) -> (0, 0)` and 300 random points match Shirley-Chiu within `1e-5`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
