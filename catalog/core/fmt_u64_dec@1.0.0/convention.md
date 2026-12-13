# core/fmt_u64_dec@1.0.0 Convention

- Inputs: `rdi = dst` (write, 20 bytes, align 1), `rsi = val` (u64)
- Output: `rax = written` (u64 in `[1, 20]`)
- Clobbers: `rax, rcx, rdx, r8, r9, r10, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r11`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `mem_write`
- Termination: nested bounded loops (<= 20 digit extractions x 4 shifts + <= 10 reverse swaps = 90 iterations max)
