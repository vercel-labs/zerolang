# eth/vlan_pcp_of x86-64 convention

- ABI: `rdi = tci` (`0..65535`) -> `rax = pcp` (`0..7`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
