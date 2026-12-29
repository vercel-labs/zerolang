# path/glob_literal_prefix_len x86-64 convention

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` -> `rax = prefix_len` (`0..len`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
