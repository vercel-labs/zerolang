# core/parse_u64_dec@0.0.0 Convention

- Inputs: `rdi = buf` (read, `len` bytes, align 1), `rsi = len` (u64)
- Outputs: `rax = val` (u64, 0 on error), `rdx = status` (u32: 0=ok, 1=empty, 2=bad_digit, 3=overflow), `rcx = consumed` (u64, `0..len`)
- Clobbers: `rax, rcx, rdx, r8, r9, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r10, r11`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `pure`
- Termination: single bounded loop, at most `len` iterations
