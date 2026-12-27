# codec/leb128_decode_u64 x86-64 convention

- Parameters: `rdi` = `out_val`, `rsi` = `src`, `rdx` = `len`.
- Return: `rax` = `consumed_or_err`.
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rdx, rsi, rdi, r11, rbx, rbp, rsp, r12, r13, r14, r15.
