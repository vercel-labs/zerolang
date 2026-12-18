# shade/bump_perturb@0.0.0 proof card

- Code size: 112 bytes (34 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches Mikkelsen surface-gradient bump oracle within `1e-5` and preserves unit length.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
