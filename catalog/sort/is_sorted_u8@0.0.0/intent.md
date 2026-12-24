# sort/is_sorted_u8

Return `1` if the unsigned bytes in `[buf, buf + len)` are sorted in non-decreasing order (`buf[i] <= buf[i+1]`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.
