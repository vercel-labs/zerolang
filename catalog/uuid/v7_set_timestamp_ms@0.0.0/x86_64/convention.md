# uuid/v7_set_timestamp_ms x86-64 convention

- `rdi`: non-null read-write pointer (`span_bytes >= 16`, `align >= 1`).
- `rsi`: unsigned 64-bit millisecond timestamp (`0..281474976710655`).
- Writes big-endian 48-bit timestamp to `buf[0..6)`, preserves `buf[6..16)`, and returns `0` in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
