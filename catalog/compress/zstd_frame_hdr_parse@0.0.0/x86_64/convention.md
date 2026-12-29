# Convention (x86-64)

`rdi = buf`, `rsi = len`, returns `rax = (window_desc << 8) | fhd` or `-1`. Zero stack bytes.
