# core/parse_i64_dec@1.0.0 Convention

- Inputs: `rdi = buf` (read, `len` bytes, align 1), `rsi = len` (u64)
- Outputs: `rax = val` (i64, 0 on error), `rdx = status` (u32: 0=ok, 1=empty, 2=bad_digit, 3=overflow), `rcx = consumed` (u64, `0..len`)
- Clobbers: `rax, rcx, rdx, r8, r9, r10, r11, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `pure`
- Termination: single bounded loop, at most `len` iterations
