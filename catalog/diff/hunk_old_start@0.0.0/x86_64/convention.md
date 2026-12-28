# diff/hunk_old_start x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = start_line` (`-1` or `0..999999999`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
