# Convention (x86-64)

`rdi = dst` (align 2), `rsi = src`, `rdx = npixels` (`0..682`), `rcx = exp_bias` (`0..255`), returns `rax = 0`. Uses 16 B stack (`rbx, r12`).
