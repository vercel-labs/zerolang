# cli/long_flag_name_len x86-64 convention

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = name_len` (`-1` or `1..len-2`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
