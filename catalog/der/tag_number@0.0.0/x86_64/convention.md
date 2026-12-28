# der/tag_number x86-64 convention

- ABI: `rdi = tag` (`0..255`) -> `rax = num` (`0..31`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
