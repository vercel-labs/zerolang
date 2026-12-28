# ws/is_control_opcode x86-64 convention

- ABI: `rdi = op` (`0..15`) -> `rax = is_ctrl` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
