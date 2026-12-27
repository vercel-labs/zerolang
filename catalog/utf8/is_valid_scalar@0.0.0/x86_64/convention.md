# utf8/is_valid_scalar x86-64 convention

- `rdi`: unsigned 32-bit code point `cp` (`0..0xffffffff`).
- Returns `1` if `cp <= 0x10ffff` and not in `0xd800..0xdfff`, else `0`, in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rdi, rsi, r8, r9, r10, r11.
