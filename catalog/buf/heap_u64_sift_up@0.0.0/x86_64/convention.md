# buf/heap_u64_sift_up x86-64 convention

- Parameters: `rdi` = `arr`, `rsi` = `count`, `rdx` = `idx`.
- Return: `rax` = `final_idx`.
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
