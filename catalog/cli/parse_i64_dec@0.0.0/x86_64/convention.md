# cli/parse_i64_dec x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = val` (signed i64), `rdx = status` (`0..3`).
- Clobbers: rax, rcx, rdx, r8, r10, flags. Preserves: rsi, rdi, r9, r11, rbx, rbp, rsp, r12, r13, r14, r15.
