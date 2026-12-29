# net/ipv4_is_private x86-64 convention

- `rdi`: unsigned 32-bit packed big-endian IPv4 address (`(A << 24) | (B << 16) | (C << 8) | D`, `0..4294967295`).
- Returns `1` in `rax` if address is in `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`; otherwise `0`.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r9, r10, r11.
