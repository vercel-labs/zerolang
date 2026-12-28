# utf16/units_for_scalar x86-64 convention

- ABI: `rdi = cp` (`u32`) -> `rax = units` (`0..2`).
- Clobbers: rax, rdx, flags. Preserves: rcx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
