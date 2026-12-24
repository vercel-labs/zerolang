# codec/b64_is_valid

Return `1` if `[buf, buf + len)` is valid standard RFC 4648 Base64 (length multiple of 4, `[A-Za-z0-9+/]` alphabet, optional `=` or `==` padding strictly at the end), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.
