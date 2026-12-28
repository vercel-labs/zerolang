# yaml/is_doc_marker x86-64 convention

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = marker` (`0 | 1 | 2`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
