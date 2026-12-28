# timer/wheel_slot x86-64 convention

- ABI: `rdi = tick` (`u64`), `rsi = mask` (`0..65535`) -> `rax = slot` (`0..65535`).
- Clobbers: rax, flags. Preserves: rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
