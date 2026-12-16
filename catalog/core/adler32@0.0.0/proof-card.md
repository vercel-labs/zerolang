# core/adler32@0.0.0 proof card

- Code size: 100 bytes (25 instructions, 1 loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate --dir`.
- Standalone `verify-leaf`: passes `zerolang-leaf-v1` static verification and `builtin-x64` dual-decoder cross-check.
- Functional verification: passes all literal cases in `tests/public.json` and 500+ randomized differential cases against `zlib.adler32`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
