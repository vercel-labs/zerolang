# math/mat4_mul_vec4@0.0.0 proof card

- Code size: 50 bytes (15 instructions, 0 loops, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: passes identity, translation, and 100 randomized matrix-vector products.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
