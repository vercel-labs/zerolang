# shade/brdf_ggx_eval@0.0.0 proof card

- Code size: 1299 bytes (317 instructions, 0 loops, 96 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches anisotropic Smith-GGX + clearcoat + sheen reference oracle within `1e-4` across isotropic, anisotropic, metallic, clearcoat, sheen, and back-facing cases.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
