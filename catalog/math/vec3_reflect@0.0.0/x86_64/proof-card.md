# math/vec3_reflect@0.0.0 proof card

- Code size: 39 bytes (12 instructions, 0 loops, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: passes public vectors and 200 randomized float32 reference checks.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
