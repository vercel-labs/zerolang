# math/exp_f32@0.0.0 proof card

- Code size: 223 bytes (58 instructions, 0 loops, 0 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max relative error `2.53e-7` (`<= 3 ULP`) across 5,013 inputs spanning `[-100, +88.72]`.
- Benchmark vs `clang -O3` / `expf` (2M calls, Linux x86-64): `10.58 ns/call` vs `3.85 ns/call` (`2.75× slower`, zero-rodata polynomial).
