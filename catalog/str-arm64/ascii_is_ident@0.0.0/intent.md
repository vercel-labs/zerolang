# str-arm64/ascii_is_ident

Return `1` if `[buf, buf + len)` is a valid non-empty ASCII identifier matching `[A-Za-z_][A-Za-z0-9_]*`, else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.
