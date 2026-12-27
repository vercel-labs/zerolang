# yaml/block_seq_off x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = item_off` (`-1` or `1..len`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
