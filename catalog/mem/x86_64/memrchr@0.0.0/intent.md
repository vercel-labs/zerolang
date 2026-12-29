# mem/memrchr

Return the 0-based byte index of the last occurrence of `needle` (`dl`) in `[buf, buf + len)`, or `-1` if `needle` does not occur.

- ABI: `rdi = buf`, `rsi = len`, `rdx = needle (u8)` -> `rax = index (-1 | 0..len-1)`.
