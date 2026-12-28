# timer/remaining_ns x86-64 convention

- ABI: `rdi = now` (`u64`), `rsi = deadline` (`u64`) -> `rax = rem` (`u64`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
