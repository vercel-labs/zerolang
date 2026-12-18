# math/mat4_lookat@0.0.0 proof card

- Code size: 297 bytes (88 instructions, 0 loops, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: checks eye->origin, target->(0,0,-dist), and orthonormal rotation rows.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
