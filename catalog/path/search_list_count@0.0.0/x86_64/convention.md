# path/search_list_count x86-64 convention

- ABI: `rdi = list` (readable, span `rsi`), `rsi = len` -> `rax = count`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
