# compress/bit_width_u64 x86-64 convention

- `rdi`: unsigned 64-bit integer `x`.
- Returns bit width in `rax` (`0 <= bit_width <= 64`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r8, r9, r10, r11.
