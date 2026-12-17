# shade/mis_power@0.0.0 proof card

- Code size: 36 bytes (12 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches Veach power heuristic within `2` ULPs and satisfies `w(a, b) + w(b, a) == 1` for positive densities and `w(0, 0) == 0`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
