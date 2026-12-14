# core/strlen@1.0.0 proof card

- Code size: 22 bytes (9 instructions, 1 loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zerolang-eval catalog validate --dir`.
- Standalone verifier: passes `zerolang-eval verify-leaf` (dual-decoder cross-check, bounded loop certification, and memory bounds proof).
- Direct-call check: passes `zerolang-eval verify-leaf --calls` from a verified leaf caller with `max_param: rsi` propagation.
- Functional verification: literal public vectors in `tests/public.json` (zero max_len, empty NUL string, embedded NUL, no NUL within max_len, unaligned offset, high-bit bytes, and 4096-byte max length) plus randomized/exhaustive oracle tests in `test/catalog-group-a.test.ts`.
- Latency/throughput vs. `clang -O3` / `rustc -O3`: not yet benchmarked on a quiet reference host.
