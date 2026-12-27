# path/normalize_slashes x86-64 convention

- ABI: `rdi = dst` (writable, span `rdx`), `rsi = src` (readable, span `rdx`, disjoint from `rdi`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = out_len`.
- Side-effect class: `mem_write`.
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
