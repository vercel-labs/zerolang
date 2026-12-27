# cli/parse_log_level x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = level` (`-1..4`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
