# json/is_ws x86-64 convention

- `rdi`: unsigned 8-bit byte (`0..255`).
- Returns `1` in `rax` if `byte` is one of `0x20`, `0x09`, `0x0A`, `0x0D`; otherwise `0`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
