# cli/strip_ansi_csi x86-64 convention

- ABI: `rdi = dst` (writable, span `rdx`), `rsi = src` (readable, span `rdx`, disjoint), `rdx = len` -> `rax = out_len`.
- Side-effect class: `mem_write`.
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
