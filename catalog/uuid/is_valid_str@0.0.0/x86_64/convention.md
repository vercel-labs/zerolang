# uuid/is_valid_str x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes == rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit buffer length (`0..profile.max_input_bytes`).
- Returns `1` if `len == 36` and `buf[0..36)` is a valid RFC 9562 UUID string, else `0`, in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r9, r10, r11.
