# shade/sky_nishita@0.0.0 proof card

- Code size: 496 bytes (126 instructions, 0 loops, 0 stack bytes) plus 128 bytes `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches analytic Rayleigh + Mie sky oracle within `1e-4` across zenith, horizon, sunset, solar disk, and below-horizon rays.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
