# fmt/radix_digit_val x86-64 convention

- ABI: `rdi = ch`, `rsi = radix` (`0..255`) -> `rax = val` (`-1 | 0..35`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
