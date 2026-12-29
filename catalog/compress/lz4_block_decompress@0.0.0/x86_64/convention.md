# Convention (x86-64)

`rdi = dst`, `rsi = buf_cap` (`0..4096`), `rdx = src`, `rcx = src_len` (`0..4096`), returns `rax = decoded_len` or `-1`. Uses 24 B stack (`rbx, r12, r13`).
