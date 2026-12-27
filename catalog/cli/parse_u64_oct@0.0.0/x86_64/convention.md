# cli/parse_u64_oct x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = val`, `rdx = status` (`0..3`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
