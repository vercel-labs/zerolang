# log/logfmt_next_pair_off x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = next_off` (`0..len`).
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
