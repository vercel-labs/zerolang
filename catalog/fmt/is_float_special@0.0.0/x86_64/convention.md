# fmt/is_float_special x86-64 convention

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..2`).
- Clobbers: rax, rdx, rsi, rdi, flags. Preserves: rcx, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
