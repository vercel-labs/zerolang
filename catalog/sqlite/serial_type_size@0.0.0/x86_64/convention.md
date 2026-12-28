# sqlite/serial_type_size x86-64 convention

- ABI: `rdi = st` (`u16`) -> `rax = nbytes` (`-1` or `0..32761`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
