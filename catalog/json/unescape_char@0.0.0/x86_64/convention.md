# json/unescape_char x86-64 convention

- `rdi`: unsigned 8-bit escape selector byte (`0..255`).
- Returns signed 64-bit decoded byte (`0x08..0x5C`) in `rax`, or `-1` if invalid.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
