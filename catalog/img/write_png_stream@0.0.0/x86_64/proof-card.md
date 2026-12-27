# img/write_png_stream@0.0.0 proof card

- Code size: 752 bytes (0 SSE, 0 `.bss`, 16 stack bytes, 0 rodata).
- Static verification: passes `zero catalog validate --dir` and `zero catalog verify --dir`.
- Oracle verification: bit-exact round-trip verified via PIL/zlib across `1x1`, `7x13`, `64x48`, and `1080x12` images.
- Benchmark vs `clang -O3` (5k rows × 360px RGB8, Linux x86-64): `41.47 µs/row` vs `5.63 µs/row` (`7.36× slower`, zero-rodata bit-by-bit CRC-32).
