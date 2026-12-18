# geom/ray_tri@0.0.0 proof card

- Code size: 312 bytes (88 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches C99 Moller-Trumbore oracle within `1e-5` across front/back faces, grazing rays, edges, vertices, parallel rays, and NaN inputs.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
