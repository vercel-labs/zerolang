# geom/bvh_build_sah@0.0.1 proof card

- Code size: 1490 bytes (373 instructions, 14 loop back-edges, 144 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: built trees produce hit-for-hit equivalence with brute-force ray-triangle intersection across random, overlapping, single-triangle, and coincident degenerate meshes.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
