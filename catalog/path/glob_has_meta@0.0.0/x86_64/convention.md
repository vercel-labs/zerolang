# path/glob_has_meta x86-64 convention

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = has_meta` (`0 | 1`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
