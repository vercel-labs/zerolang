# Convention (x86-64)

`rdi = src`, `rsi = src_len`, `rdx = pos`, `rcx = base` (`0..15`), returns `rax = (consumed << 32) | total_len` or `-1`. Zero stack bytes.
