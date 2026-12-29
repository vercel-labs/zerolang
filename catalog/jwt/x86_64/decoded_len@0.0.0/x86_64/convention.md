# jwt/decoded_len x86-64 convention

- ABI: `rdi = b64url_len` (`0..max_input_bytes`) -> `rax = decoded_len` (`-1` or `0..max_input_bytes`).
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
