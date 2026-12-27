# mem-arm64/memrchr

Return the 0-based byte index of the last occurrence of `needle` (`w2[7:0]`) in `[buf, buf + len)`, or `-1` if `needle` does not occur.

- ABI: `x0 = buf`, `x1 = len`, `x2 = needle (u8)` -> `x0 = index (-1 | 0..len-1)`.
