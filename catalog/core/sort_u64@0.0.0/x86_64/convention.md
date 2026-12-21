# core/sort_u64@0.0.0 Convention

- Inputs: `rdi = arr` (readwrite, `count * 8` bytes, align 8), `rsi = count` (u64)
- Outputs: none (sorts `arr` in place)
- Clobbers: `rax, rcx, rdx, r8, r9, r10, r11, flags`
- Preserves: `rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi`
- Stack: 0 bytes, 8-byte aligned
- Side effects: `mem_write`
- Termination: nested bounded loop (iterative Heapsort, at most `count * 64` sift steps)
