# img/fmt_ppm_header@0.0.0 proof card

- Code size: 150 bytes (43 instructions, 3 loops, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zero catalog validate --dir`.
- Decoder cross-check: passes `decodeLeaf`, `buildCfg`, and `builtin-x64` dual-decoder `crossCheck`.
- Standalone `verify-leaf`: not applicable under single-buffer read-only `LEAF_PROFILE`, awaits multi-region `zero catalog verify`.
- Functional verification: passes all literal cases in `tests/public.json` and 500 randomized cases across `[1, 65535]^2`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
