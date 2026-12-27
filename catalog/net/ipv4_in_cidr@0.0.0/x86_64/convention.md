# net/ipv4_in_cidr x86-64 convention

- ABI: `rdi = addr` (`u32`), `rsi = net` (`u32`), `rdx = prefix_len` (`0..32`) -> `rax = in_cidr` (`0 | 1`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
