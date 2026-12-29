# csv/field_count x86-64 convention

- ABI: `rdi = row` (readable, span `rsi`), `rsi = len` -> `rax = fields` (`-1`, `0`, or field count).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
