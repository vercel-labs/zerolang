# uuid/set_v7_bits x86-64 convention

- `rdi`: non-null read-write pointer (`span_bytes >= 16`, `align >= 1`, writable regions `[scratch, arena, framebuf, stack]`).
- Mutates `buf[6]` (`(buf[6] & 0x0f) | 0x70`) and `buf[8]` (`(buf[8] & 0x3f) | 0x80`).
- Returns `0` in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
