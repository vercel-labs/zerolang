# cli/parse_size_unit_shift x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = shift` (`-1`, `0`, `10`, `20`, `30`, or `40`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
