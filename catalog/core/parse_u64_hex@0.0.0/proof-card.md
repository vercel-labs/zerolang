# Proof Card: core/parse_u64_hex@0.0.0

- Code size: 95 bytes (32 instructions, 1 bounded loop, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Leaf verifier (`zerolang-eval verify-leaf`): PASS (dual-decoder cross-check with GNU `objdump`)
- Direct-call verification (`verify-leaf --calls`): PASS
- Runtime verification: 0, max, mixed case, leading zeros, overflow at 17th significant nibble, exhaustive check of all 256 byte values, and randomized differential tests.
