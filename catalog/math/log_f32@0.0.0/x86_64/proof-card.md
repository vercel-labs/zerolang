# math/log_f32@0.0.0 proof card

- Code size: 220 bytes (55 instructions, 0 loops, 0 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: measured max relative error `1.59e-7` (`<= 2 ULP`) across 5,012 positive inputs spanning `[2^-126, 3.4e38]`.
- Benchmark vs `clang -O3` / `logf` (2M calls, Linux x86-64): `7.23 ns/call` vs `4.95 ns/call` (`1.46× slower`, zero-rodata polynomial).
