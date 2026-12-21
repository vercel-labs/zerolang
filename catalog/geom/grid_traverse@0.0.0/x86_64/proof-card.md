# geom/grid_traverse@0.0.0 proof card

- Code size: 1171 bytes (303 instructions, 1 loop, 112 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches reference 3D DDA oracle across 500 random rays over an 8x8x8 sparse voxel grid, plus contract-minimum guarded 1-byte buffers and hostile overflowing header dimensions.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
