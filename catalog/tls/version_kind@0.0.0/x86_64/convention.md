# tls/version_kind x86-64 convention

- ABI: `rdi = ver` (`u16`) -> `rax = kind` (`0..5`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
