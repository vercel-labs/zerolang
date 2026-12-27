# net/ipv4_is_link_local x86-64 convention

- ABI: `rdi = ipv4_be32` (`u32`) -> `rax = is_link_local` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
