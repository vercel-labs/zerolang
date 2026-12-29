# Calling Convention: utf8/count_codepoints@0.0.0 (x86-64)

- Inputs: `rdi`=`buf`, `rsi`=`len` in `[0, 4096]`.
- Output: `rax` = count of lead bytes (`<= len`, proved in `spec.json`).
- Clobbers: `rax`, `rcx`, `rdx`, `flags`. Stack: 0 bytes.
