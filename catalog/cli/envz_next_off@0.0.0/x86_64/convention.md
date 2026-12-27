# cli/envz_next_off x86-64 convention

- ABI: `rdi = envz` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = next_off` (`0..len`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
