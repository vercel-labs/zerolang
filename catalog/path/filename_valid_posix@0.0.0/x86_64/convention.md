# path/filename_valid_posix x86-64 convention

- ABI: `rdi = name` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
