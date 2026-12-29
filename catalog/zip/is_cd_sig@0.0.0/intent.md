# zip/is_cd_sig@0.0.0

## x86_64

Return `1` if `len >= 46` and `[buf, buf + 4)` matches the PKWARE ZIP central directory file header signature `"PK\x01\x02"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 45 bytes -> `0`; 46 bytes with `PK\x01\x02` -> `1`; local/EOCD signatures -> `0`.

## arm64

Return `1` if `len >= 46` and `[buf, buf + 4)` matches the PKWARE ZIP central directory file header signature `"PK\x01\x02"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 45 bytes -> `0`; 46 bytes with `PK\x01\x02` -> `1`; local/EOCD signatures -> `0`.
