# json/needs_escape x86-64 convention

- `rdi`: unsigned 8-bit byte (`0..255`).
- Returns `1` in `rax` if `byte < 0x20`, `byte == 0x22` (`"`), or `byte == 0x5C` (`\`); otherwise `0`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
