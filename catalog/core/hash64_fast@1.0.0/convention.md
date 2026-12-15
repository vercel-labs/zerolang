# core/hash64_fast@1.0.0 Convention

- Inputs: `rdi = buf` (read, `len` bytes, align 1), `rsi = len` (u64), `rdx = seed` (u64)
- Output: `rax = hash` (u64)
- Clobbers: `rax, rcx, rdx, r10, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r8, r9, r11`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `pure`
- Termination: 8-byte word loop (`floor(len / 8)` iterations) + byte tail loop (`len mod 8` iterations), total `<= len`
