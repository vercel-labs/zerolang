# zip/is_eocd_sig@0.0.0

## x86_64

Return `1` if `len >= 22` and `[buf, buf + 4)` matches the PKWARE ZIP end-of-central-directory signature `"PK\x05\x06"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 21 bytes -> `0`; 22 bytes with `PK\x05\x06` -> `1`; local/central-dir signatures -> `0`.

## arm64

Return `1` if `len >= 22` and `[buf, buf + 4)` matches the PKWARE ZIP end-of-central-directory signature `"PK\x05\x06"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 21 bytes -> `0`; 22 bytes with `PK\x05\x06` -> `1`; local/central-dir signatures -> `0`.
