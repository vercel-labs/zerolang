# Convention (x86-64)

`rdi = dst` (align 2), `rsi = src` (align 2), `rdx = npixels` (`0..682`), `rcx = mat` (36 B, align 4), returns `rax = 0`. Uses 24 B stack (`rbx, r12, r13`).
