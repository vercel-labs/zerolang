# Convention (x86-64)

`rdi = dst`, `rsi = row0`, `rdx = row1`, `rcx = out_pixels` (`0..682`, contract precondition), returns `rax = 0`. Zero stack bytes.
