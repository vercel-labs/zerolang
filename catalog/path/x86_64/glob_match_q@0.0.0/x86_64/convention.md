# path/glob_match_q x86-64 convention

- ABI: `rdi = pat`, `rsi = text` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = matched` (`0 | 1`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rdx, rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
