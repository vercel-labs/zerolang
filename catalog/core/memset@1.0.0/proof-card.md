# core/memset@1.0.0 proof card

- Code size: 63 bytes (19 instructions, 2 loops, 0 stack bytes, 0 callee-saved registers used).
- Bundle validation: passes `zerolang-eval catalog validate --dir`.
- Decoder cross-check: passes `decodeLeaf` + `objdump` dual-decoder cross-check and `buildCfg` structural verification.
- Standalone `verify-leaf`: not applicable under current `LEAF_PROFILE` (read-only single-buffer ABI); awaits contract-parameterized `verify-routine` mode.
- Direct-call check: `contract.json` parses cleanly in `verify-leaf --calls` and is gated by `capability-denied` under pure `LEAF_PROFILE`.
- Functional verification: literal public vectors in `tests/public.json` (zero length, 1..23 bytes, unaligned offsets, `0x00`/`0x7f`/`0x80`/`0xff`, guard bytes, and 4096-byte max length) plus exhaustive byte-value and randomized oracle tests in `test/catalog-group-a.test.ts`.
- Latency/throughput vs. `clang -O3` / `rustc -O3`: not yet benchmarked on a quiet reference host.
