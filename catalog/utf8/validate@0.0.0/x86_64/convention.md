# Calling Convention: utf8/validate@0.0.0 (x86-64)

- Inputs: `rdi`=`buf`, `rsi`=`len` in `[0, 4096]`.
- Output: `rax` = `0` if valid RFC 3629 UTF-8, `-1` if invalid.
- Clobbers: `rax`, `rcx`, `rdx`, `flags`. Stack: 0 bytes.
