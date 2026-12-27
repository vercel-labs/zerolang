# compress/zlib_cmf_valid x86-64 convention

- `rdi`: unsigned 8-bit zlib CMF byte (`0..255`).
- Returns `1` if valid DEFLATE CMF (`CM == 8 && CINFO <= 7`), else `0`, in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rdi, rsi, r8, r9, r10, r11.
