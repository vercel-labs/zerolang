# path/join_sep_needed x86-64 convention

- ABI: `rdi = base` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = needed` (`0 | 1`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
