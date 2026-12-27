# compress/gzip_stored_decode x86-64 convention

- `rdi`: non-null writable destination pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rsi`.
- `rsi`: non-null readable gzip stream pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rdi`.
- `rdx`: unsigned 64-bit input byte length (`0 <= src_len <= profile.max_copy_bytes`).
- Returns decoded payload length in `rax` (`0..src_len`), or `-1` on any header, NLEN, length, CRC-32, or ISIZE mismatch.
- Clobbers: rax, rcx, r9, r10, r11, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8. Stack: 8 bytes.
