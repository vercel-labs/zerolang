# Convention (x86-64)

`rdi = src`, `rsi = src_len`, `rdx = index` (256 B), `rcx = prev_rgba`, returns `rax = (run << 40) | (consumed << 32) | rgba_u32` or `UINT64_MAX`. Uses 24 B stack (`rbx, r12, r13`).
