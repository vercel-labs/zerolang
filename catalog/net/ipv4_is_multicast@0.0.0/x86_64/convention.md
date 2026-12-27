# net/ipv4_is_multicast x86-64 convention

- ABI: `rdi = ipv4_be32` (`u32`) -> `rax = is_multicast` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
