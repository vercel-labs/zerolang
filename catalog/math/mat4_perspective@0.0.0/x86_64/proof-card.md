# math/mat4_perspective@0.0.0 proof card

- Code size: 86 bytes (22 instructions, 0 loops, 0 stack bytes).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: checks near/far depth mapping and aspect scaling.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
