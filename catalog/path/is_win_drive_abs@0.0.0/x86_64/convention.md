# path/is_win_drive_abs x86-64 convention

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = is_drive_abs` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
