# net/ipv4_cidr_mask x86-64 convention

- ABI: `rdi = prefix_len` (`0..32`) -> `rax = mask` (`u32`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
