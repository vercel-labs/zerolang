# fmt/u64_bin_len x86-64 convention

- ABI: `rdi = v` (`u64`) -> `rax = digits` (`1..64`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
