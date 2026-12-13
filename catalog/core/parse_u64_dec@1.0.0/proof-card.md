# Proof Card: core/parse_u64_dec@1.0.0

- Code size: 87 bytes (29 instructions, 1 bounded loop, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Leaf verifier (`zerolang-eval verify-leaf`): PASS (dual-decoder cross-check with GNU `objdump`)
- Direct-call verification (`verify-leaf --calls`): PASS (including `max_param: "rsi"` postcondition on `rcx`)
- Runtime verification: 0, max, overflow boundaries, empty input, all 246 non-digit byte values, leading zeros, and randomized differential tests.
