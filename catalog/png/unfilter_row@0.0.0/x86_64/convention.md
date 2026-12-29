# Convention (x86-64)

`rdi = cur`, `rsi = prev`, `rdx = row_bytes`, `rcx = bpp`, `r8 = filter_type`, returns `rax = 0|-1`. Uses 24 B stack (`rbx, r12, r13`).
