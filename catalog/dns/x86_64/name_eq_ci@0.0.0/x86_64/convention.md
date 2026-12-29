# dns/name_eq_ci x86-64 convention

- ABI: `rdi = a` (readable, span `rdx`), `rsi = b` (readable, span `rdx`), `rdx = len` -> `rax = equal` (`0 | 1`).
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
