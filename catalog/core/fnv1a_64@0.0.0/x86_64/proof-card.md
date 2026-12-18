# Proof Card: core/fnv1a_64@0.0.0

- Code size: 41 bytes (12 instructions, 1 bounded loop, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Leaf verifier (`zerolang-eval verify-leaf`): PASS (dual-decoder cross-check with GNU `objdump`)
- Direct-call verification (`verify-leaf --calls`): PASS
- Runtime verification: standard FNV-1a test vectors, streaming/seeded cases, edge cases, and randomized differential tests against independent reference implementation.
