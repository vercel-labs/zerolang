# Proof Card: core/fmt_u64_dec@0.0.0

- Code size: 123 bytes (42 instructions, 3 reducible loops, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Dual-decoder cross-check (`decodeLeaf` + GNU `objdump`) and CFG check (`buildCfg`): PASS (strictly within v1 ISA allowlist, no `div`/`mul`)
- Note on `verify-leaf`: `zerolang-eval verify-leaf` hard-codes read-only `buf` and `pure` side effects; cannot verify `mem_write` routines against their own `contract.json`.
- Runtime verification: 0, powers of 10 +/- 1, powers of 2 +/- 1, INT64_MAX, UINT64_MAX, guard-byte checks, and round-trip tests with `parse_u64_dec`.
