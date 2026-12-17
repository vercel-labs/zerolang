# img/tonemap_agx@0.0.0 proof card

- Code size: 468 bytes (127 instructions, 0 loops, 0 stack bytes) plus 160 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches AgX inset/log2/sigmoid/outset reference oracle within `1e-4` across dark, midtone, saturated, and bright HDR colors.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
