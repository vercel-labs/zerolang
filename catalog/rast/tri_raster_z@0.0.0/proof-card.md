# rast/tri_raster_z@0.0.0 proof card

- Code size: 929 bytes (233 instructions, 2 loops, 112 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: pixel-exact match against reference Pineda top-left fill oracle across single triangles, shared-edge watertight quads, overlapping depth-tested triangles, and out-of-bounds clipped triangles.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
