# Proof Card: core/parse_i64_dec@1.0.0

- Code size: 127 bytes (45 instructions, 1 bounded loop, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Leaf verifier (`zerolang-eval verify-leaf`): PASS (dual-decoder cross-check with GNU `objdump`)
- Direct-call verification (`verify-leaf --calls`): PASS
- Runtime verification: 0, -0, +0, INT64_MAX, INT64_MIN, overflow at both ends, lone signs, bad digits, and randomized differential tests.
