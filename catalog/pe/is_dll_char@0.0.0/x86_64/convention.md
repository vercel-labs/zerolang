# pe/is_dll_char x86-64 convention

- ABI: `rdi = chars` (`u16`) -> `rax = is_dll` (`0 | 1`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
