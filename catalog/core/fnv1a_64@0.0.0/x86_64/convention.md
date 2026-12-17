# core/fnv1a_64@0.0.0 Convention

- Inputs: `rdi = buf` (read, `len` bytes, align 1), `rsi = len` (u64), `rdx = seed` (u64)
- Output: `rax = hash` (u64)
- Clobbers: `rax, rcx, r8, r9, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, rdx, r10, r11`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `pure`
- Termination: single bounded loop, at most `len` iterations
