# geom/ray_aabb@0.0.0 proof card

- Code size: 134 bytes (41 instructions, 0 loops, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches C99/Python Kay-Kajiya slab oracle on unit-box hits, misses, behind-ray boxes, axis-aligned zero directions, subnormals, and NaN cases.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
