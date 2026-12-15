# core/memmove@1.0.0 proof card

- Code size: 116 bytes (39 instructions, 4 loops, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zerolang-eval catalog validate --dir`.
- Decoder cross-check: passes `decodeLeaf` + `objdump` dual-decoder cross-check and `buildCfg` structural verification.
- Standalone `verify-leaf`: not applicable under current `LEAF_PROFILE` (read-only single-buffer ABI); awaits contract-parameterized `verify-routine` mode.
- Direct-call check: `contract.json` parses cleanly in `verify-leaf --calls` and is gated by `capability-denied` under pure `LEAF_PROFILE`.
- Functional verification: literal public vectors in `tests/public.json` (zero length, self-copy, forward/backward overlap at offsets 1/3/7/8/9, disjoint, unaligned, and 4096-byte max length) plus exhaustive overlap and randomized oracle tests in `test/catalog-group-a.test.ts`.
- Latency/throughput vs. `clang -O3` / `rustc -O3`: not yet benchmarked on a quiet reference host.
