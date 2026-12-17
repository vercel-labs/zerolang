# geom/bvh_traverse@0.0.0 proof card

- Code size: 802 bytes (205 instructions, 2 loops, 48 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches brute-force closest-hit Moller-Trumbore oracle across 500 random rays over 64- and 256-triangle SAH-built BVHs, plus contract-minimum guarded buffers and hostile out-of-bounds, wraparound, and cyclic BVH node inputs.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
