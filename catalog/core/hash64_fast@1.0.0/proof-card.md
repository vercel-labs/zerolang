# Proof Card: core/hash64_fast@1.0.0

- Code size: 125 bytes (37 instructions, 2 bounded loops, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Leaf verifier (`zerolang-eval verify-leaf`): PASS (dual-decoder cross-check with GNU `objdump`, both 8-byte word loop and byte tail loop certified)
- Direct-call verification (`verify-leaf --calls`): PASS
- Runtime verification: lengths 0..64+, zero/max seeds, avalanche bit-flip sensitivity, collision-free check on 4,096 distinct keys, and randomized differential tests.
