# rast/clip_tri_frustum@0.0.0 proof card

- Code size: 152 bytes (48 instructions, 1 loop, 0 stack bytes), no `rodata.bin`.
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: matches Sutherland-Hodgman `z >= 0` near-plane clipping across 0, 1, 2, and 3 vertices inside, plus exact `z == 0` boundary cases.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
