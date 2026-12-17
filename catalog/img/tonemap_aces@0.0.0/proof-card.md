# img/tonemap_aces@0.0.0 proof card

- Code size: 51 bytes (16 instructions, 0 loops, 0 stack bytes) plus 96 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches Narkowicz ACES Filmic oracle within `2` ULPs across negative, zero, midtone, and high-dynamic-range inputs.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
