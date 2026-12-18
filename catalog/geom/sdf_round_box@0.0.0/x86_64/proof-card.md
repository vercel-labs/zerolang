# geom/sdf_round_box@0.0.0 proof card

- Code size: 91 bytes (26 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches C99 rounded-box SDF oracle within `2` ULPs across interior, face, edge, and corner points.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
