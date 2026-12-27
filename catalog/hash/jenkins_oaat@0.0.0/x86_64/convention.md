# hash/jenkins_oaat x86-64 convention

- Parameters: `rdi` = `buf`, `rsi` = `len`.
- Return: `rax` = `hash`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
