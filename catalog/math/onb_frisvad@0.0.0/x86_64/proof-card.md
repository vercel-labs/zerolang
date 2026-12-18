# math/onb_frisvad@0.0.0 proof card

- Code size: 153 bytes (44 instructions, 0 loops, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: passes poles `(0,0,+-1)`, axes, and 200 random unit normals within `1e-5`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
