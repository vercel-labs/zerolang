# timer/poll_revents_kind x86-64 convention

- ABI: `rdi = revents` (`0..65535`) -> `rax = kind` (`0..5`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
