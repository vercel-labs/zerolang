# Calling Convention: utf8/decode_one@0.0.0 (x86-64)

- Inputs: `rdi`=`buf`, `rsi`=`len` in `[0, 4096]`.
- Output: `rax` = `(codepoint << 3) | byte_len` (`byte_len` in `1..4`) or `-1`.
- Clobbers: `rax`, `rcx`, `rdx`, `r8`, `flags`. Stack: 0 bytes.
