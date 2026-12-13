# Proof Card: core/fmt_i64_dec@1.0.0

- Code size: 143 bytes (49 instructions, 3 reducible loops, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Dual-decoder cross-check (`decodeLeaf` + GNU `objdump`) and CFG check (`buildCfg`): PASS (strictly within v1 ISA allowlist)
- Note on `verify-leaf`: `zerolang-eval verify-leaf` hard-codes read-only `buf`, `pure` side effects, and `maxLeafBytes = 128`; cannot verify `mem_write` catalog routines against their own `contract.json`.
- Runtime verification: 0, +/-1, +/-9, +/-10, INT64_MAX, INT64_MIN, INT64_MIN+1, guard-byte checks, and round-trip tests with `parse_i64_dec`.
