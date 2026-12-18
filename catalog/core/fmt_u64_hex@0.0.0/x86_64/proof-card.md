# Proof Card: core/fmt_u64_hex@0.0.0

- Code size: 71 bytes (25 instructions, 2 reducible loops, 0 stack bytes)
- Catalog validator (`zerolang-eval catalog validate`): PASS
- Dual-decoder cross-check (`decodeLeaf` + GNU `objdump`) and CFG check (`buildCfg`): PASS (strictly within v1 ISA allowlist)
- Note on `verify-leaf`: `zerolang-eval verify-leaf` currently hard-codes `zerolang-leaf-v1` where `rdi` is read-only `buf` and only `pure` side effects are enabled; a contract-parameterized catalog verifier for `mem_write` routines is not yet in the CLI.
- Runtime verification: 0, 1, nibble boundaries, powers of 16, INT64_MAX, INT64_MIN bit pattern, UINT64_MAX, guard-byte checks, and round-trip tests with `parse_u64_hex`.
