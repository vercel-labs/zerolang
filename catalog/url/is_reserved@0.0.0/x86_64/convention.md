# url/is_reserved x86-64 convention

- `rdi`: unsigned 8-bit byte (`0..255`).
- Returns `1` in `rax` if `byte` is an RFC 3986 §2.2 reserved delimiter, `0` otherwise.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r8, r9, r10, r11.
