# tap/fault_should_inject x86-64 convention

- ABI: `rdi = step`, `rsi = period` (`u32`) -> `rax = inject` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
