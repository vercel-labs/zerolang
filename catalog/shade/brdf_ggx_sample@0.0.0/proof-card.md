# shade/brdf_ggx_sample@0.0.0 proof card

- Code size: 1307 bytes (332 instructions, 0 loops, 112 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches Dupuy-Benyoub GGX VNDF oracle within `1e-4` and passes white-furnace energy conservation (`E[weight] <= 1.0` for `F0 = (1, 1, 1)` across roughnesses `0.05..0.9`).
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
