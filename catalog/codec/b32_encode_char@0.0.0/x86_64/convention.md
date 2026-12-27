# codec/b32_encode_char x86-64 convention

- `rdi`: unsigned 8-bit index (`0..255`).
- Returns RFC 4648 §6 Base32 ASCII byte (`0x32..0x37` or `0x41..0x5A`) in `rax`, or `-1` if `>= 32`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
