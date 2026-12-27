# json/depth_delta x86-64 convention

- `rdi`: unsigned 8-bit byte (`0..255`).
- Returns signed 64-bit integer in `rax`: `+1` for `0x7B`/`0x5B`, `-1` for `0x7D`/`0x5D`, else `0`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
