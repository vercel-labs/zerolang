# core/memchr@0.0.0 proof card

- Code size: 28 bytes (12 instructions, 1 loop, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zerolang-eval catalog validate --dir`.
- Standalone verifier: passes `zerolang-eval verify-leaf` (dual-decoder cross-check, bounded loop certification, and memory bounds proof).
- Direct-call check: passes `zerolang-eval verify-leaf --calls` from a verified leaf caller.
- Functional verification: literal public vectors in `tests/public.json` (zero length, first/middle/last match, duplicate match, absent, NUL/0xff bytes, unaligned offset, and 4096-byte max length) plus randomized/exhaustive oracle tests in `test/catalog-group-a.test.ts`.
- Latency/throughput vs. `clang -O3` / `rustc -O3`: not yet benchmarked on a quiet reference host.
