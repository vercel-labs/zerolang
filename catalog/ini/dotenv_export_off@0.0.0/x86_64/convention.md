# ini/dotenv_export_off x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = key_off` (`0..len`).
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
