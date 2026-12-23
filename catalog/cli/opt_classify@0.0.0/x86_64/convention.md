# Calling Convention: cli/opt_classify@0.0.0 (x86-64)

- Inputs: `rdi` = `arg`, `rsi` = `len` in `[0, 4096]`.
- Output: `rax` in `{0, 1, 2, 3}`.
- Clobbers: `rax`, `rcx`, `flags`. Stack: 0 bytes.
