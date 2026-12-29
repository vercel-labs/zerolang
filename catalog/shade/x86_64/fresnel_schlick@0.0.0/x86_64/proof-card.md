# shade/fresnel_schlick@0.0.0 proof card

- Code size: 60 bytes (17 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches `F0 + (1 - F0) * (1 - clamp(cos, 0, 1))^5` within `2` ULPs across normal, grazing, and out-of-range cosines.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
