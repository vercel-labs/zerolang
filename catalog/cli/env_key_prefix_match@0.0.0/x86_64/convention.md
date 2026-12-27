# cli/env_key_prefix_match x86-64 convention

- ABI: `rdi = entry`, `rsi = key_eq` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = matched` (`0 | 1`).
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
