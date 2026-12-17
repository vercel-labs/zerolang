# geom/grid_traverse@0.0.0 proof card

- Code size: 1072 bytes (282 instructions, 3 loops, 112 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches Amanatides-Woo 3D DDA reference oracle across interior starts, external entries, axis-aligned rays, negative directions, misses, and step-cap cutoffs.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
