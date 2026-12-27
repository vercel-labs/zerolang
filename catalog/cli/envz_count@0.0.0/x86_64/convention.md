# cli/envz_count x86-64 convention

- ABI: `rdi = envz` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = count`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
