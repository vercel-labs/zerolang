# img/write_png_stored@0.0.0 proof card

- Code size: 542 bytes (149 instructions, 5 loops, 48 stack bytes, callee-saved `rbx`, `rbp`, `r12`..`r15`).
- Bundle validation: passes `zero catalog validate --dir`.
- Decoder cross-check: passes `decodeLeaf`, `buildCfg`, and `builtin-x64` dual-decoder `crossCheck`.
- Standalone `verify-leaf`: not applicable under single-buffer read-only `LEAF_PROFILE`, awaits multi-region `zero catalog verify`.
- Functional verification: passes all literal cases in `tests/public.json` and multi-resolution PNG + `zlib.decompress` round-trip tests up to `320 x 240`.
- Latency and throughput versus `clang -O3` and `rustc -O3`: not measured.
