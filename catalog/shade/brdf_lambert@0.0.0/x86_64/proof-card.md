# shade/brdf_lambert@0.0.0 proof card

- Code size: 49 bytes (14 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches `albedo / pi * max(0, dot(N, L))` within `2` ULPs across front-lit, grazing, and back-lit directions.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
