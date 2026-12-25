# codec/url_percent_valid

Return `1` if every `'%'` escape in `[buf, buf + len)` is followed by two valid ASCII hex digits (`[0-9A-Fa-f]`, RFC 3986 percent-encoding), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.
