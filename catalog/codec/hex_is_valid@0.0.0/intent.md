# codec/hex_is_valid

Return `1` if `[buf, buf + len)` has even length and consists solely of ASCII hexadecimal digits (`0-9`, `A-F`, `a-f`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.
