# path/common_prefix_len x86-64 convention

- ABI: `rdi = a`, `rsi = b` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = prefix_len` (`0..len`).
- Side-effect class: `pure`.
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
