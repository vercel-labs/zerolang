# Proof Card: core/sort_u64@0.0.0

- Code size: 111 bytes (37 instructions, 2 reducible loops, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Dual-decoder cross-check (`decodeLeaf` + GNU `objdump`) and CFG check (`buildCfg`): PASS (strictly within v1 ISA allowlist)
- Note on `verify-leaf`: `zerolang-eval verify-leaf` hard-codes read-only `buf` and `pure` side effects; cannot verify `mem_write` routines against their own `contract.json`.
- Runtime verification: empty/singleton/2-element arrays, unsigned high-bit ordering, duplicates, sorted/reverse/organ-pipe/all-equal patterns, exhaustive permutations of size 0..6, and randomized arrays up to 2,048 elements with guard words.
