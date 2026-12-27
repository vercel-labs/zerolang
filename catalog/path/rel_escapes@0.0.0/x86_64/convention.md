# path/rel_escapes x86-64 convention

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = escapes` (`0 | 1`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
