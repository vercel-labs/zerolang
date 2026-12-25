# Calling Convention: cli/opt_split_eq@0.0.0 (x86-64)

- Inputs: `rdi` = `arg`, `rsi` = `len` in `[0, 4096]`.
- Output: `rax` = index of `'='` or `-1`.
- Clobbers: `rax`, `rcx`, `flags`. Stack: 0 bytes.
