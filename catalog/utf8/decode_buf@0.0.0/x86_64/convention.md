# utf8/decode_buf x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes = rdx * 4`, `align >= 4`), disjoint from `rsi`.
- `rsi`: non-null readable UTF-8 byte pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rdi`.
- `rdx`: unsigned 64-bit byte length (`0 <= len <= profile.max_copy_bytes`).
- Returns number of decoded `u32` scalars in `rax` (`0..len`), or `-1` on invalid UTF-8.
- Clobbers: rax, rcx, r9, r11, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r10. Stack: 16 bytes.
