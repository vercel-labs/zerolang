# tap/assert_in_range_u64 x86-64 convention

- ABI: `rdi = val`, `rsi = lo`, `rdx = hi` (`u64`) -> `rax = ok` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
