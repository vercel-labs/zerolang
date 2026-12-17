# img/linear_to_srgb@0.0.0 proof card

- Code size: 261 bytes (68 instructions, 1 loop, 0 stack bytes) plus 96 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches IEC 61966-2-1 sRGB oracle within `0` LSB across all 256 output levels and 10,001 uniform samples in `[0, 1]`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
