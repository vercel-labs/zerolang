# core/fmt_u64_hex@1.0.0 Convention

- Inputs: `rdi = dst` (write, 16 bytes, align 1), `rsi = val` (u64)
- Output: `rax = written` (u64 in `[1, 16]`)
- Clobbers: `rax, rcx, rdx, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r8, r9, r10, r11`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `mem_write`
- Termination: two sequential bounded loops, at most 32 total iterations
