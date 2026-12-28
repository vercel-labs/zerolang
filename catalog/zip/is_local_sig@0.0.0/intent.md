# zip/is_local_sig@0.0.0

Return `1` if `len >= 30` and `[buf, buf + 4)` matches the PKWARE ZIP local file header signature `"PK\x03\x04"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 29 bytes -> `0`; 30 bytes with `PK\x03\x04` -> `1`; central-dir/EOCD signatures -> `0`.
