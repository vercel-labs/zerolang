# codec/b32_decode_char x86-64 convention

- `rdi`: unsigned 8-bit byte (`0..255`).
- Returns RFC 4648 §6 5-bit value (`0..31`) in `rax`, or `-1` if not a valid Base32 data symbol.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
