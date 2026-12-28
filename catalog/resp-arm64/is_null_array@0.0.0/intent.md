# resp-arm64/is_null_array@0.0.0

Return `1` if `[buf, buf + len)` starts with the RESP2 null array `"*-1\r\n"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_null` (`0 | 1`).
- Edge cases: `"*-1\r\n"` -> `1`; `"*-1\r\n*0\r\n"` -> `1`; `"*-1\r"` -> `0`; `"*0\r\n"` -> `0`; `"$-1\r\n"` -> `0`.
