# cli/envz_val_off x86-64 convention

- ABI: `rdi = entry` (readable, span `rsi`), `rsi = len` -> `rax = val_off` (`-1` or `2..len`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
