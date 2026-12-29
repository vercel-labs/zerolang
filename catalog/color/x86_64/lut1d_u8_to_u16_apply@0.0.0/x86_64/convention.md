# Convention (x86-64)

`rdi = dst` (align 2), `rsi = src`, `rdx = n` (`0..2048`), `rcx = lut` (512 B, align 2), returns `rax = 0`. Zero stack bytes.
