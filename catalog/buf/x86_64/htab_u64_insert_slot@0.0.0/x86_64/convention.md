# buf/htab_u64_insert_slot x86-64 convention

- Parameters: `rdi` = `states`, `rsi` = `keys`, `rdx` = `cap`, `rcx` = `start_idx`, `r8` = `target_key`.
- Return: `rax` = `slot_or_err`.
- Clobbers: rax, rcx, r9, r10, r11, flags. Preserves: rdx, rsi, rdi, r8, rbx, rbp, rsp, r12, r13, r14, r15.
