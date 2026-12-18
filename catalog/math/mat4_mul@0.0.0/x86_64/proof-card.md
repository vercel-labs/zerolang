# math/mat4_mul@0.0.0 proof card

- Code size: 85 bytes (26 instructions, 1 loop of 4 iterations, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: passes identity, scale/translate, and 100 randomized 4x4 products.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
