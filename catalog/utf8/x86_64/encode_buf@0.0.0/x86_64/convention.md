# utf8/encode_buf x86-64 convention

- `rdi`: non-null writable UTF-8 byte pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rsi`.
- `rsi`: non-null readable `u32` scalar array pointer (`span_bytes = rdx`, `align >= 4`), disjoint from `rdi`.
- `rdx`: unsigned 64-bit source byte length (`0 <= src_bytes <= profile.max_copy_bytes`).
- Returns total UTF-8 bytes written in `rax` (`0..src_bytes`), or `-1` on any invalid scalar value.
- Clobbers: rax, rcx, r8, r9, r10, r11, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi. Stack: 16 bytes.
