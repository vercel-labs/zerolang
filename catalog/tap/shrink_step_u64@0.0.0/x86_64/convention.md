# tap/shrink_step_u64 x86-64 convention

- ABI: `rdi = lo`, `rsi = hi` (`u64`) -> `rax = mid` (`u64`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
