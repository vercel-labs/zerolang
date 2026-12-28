# riff/chunk_padded_size x86-64 convention

- ABI: `rdi = dlen` (`u32`) -> `rax = total` (`-1` or `8..2147483640`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
