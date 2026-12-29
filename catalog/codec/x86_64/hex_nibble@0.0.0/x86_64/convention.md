# codec/hex_nibble x86-64 convention

- `rdi`: unsigned 8-bit byte (`0..255`).
- Returns 4-bit hex nibble (`0..15`) in `rax`, or `-1` if not an ASCII hex digit.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
