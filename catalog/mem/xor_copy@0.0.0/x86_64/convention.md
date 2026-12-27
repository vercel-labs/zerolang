# mem/xor_copy x86-64 convention

- `rdi`: non-null writable destination pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rsi`.
- `rsi`: non-null readable source pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rdi`.
- `rdx`: unsigned 64-bit byte length (`0 <= len <= profile.max_copy_bytes`).
- `rcx`: unsigned 8-bit XOR mask byte (`0..255`).
- Returns `len` (bytes written) in `rax`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r10, r11.
