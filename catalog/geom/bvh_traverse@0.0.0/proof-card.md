# geom/bvh_traverse@0.0.0 proof card

- Code size: 682 bytes (175 instructions, 2 loops, 32 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches brute-force ray-triangle scan across random, overlapping, and degenerate meshes built by `geom/bvh_build_sah@0.0.0`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
