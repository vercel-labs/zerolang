# sqlite/has_magic@0.0.0

## x86_64

Return `1` if `len >= 100` (full SQLite 3 database header) and `[buf, buf + 16)` matches `"SQLite format 3\0"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 99 bytes -> `0`; valid 100-byte header -> `1`; missing NUL terminator or wrong version digit -> `0`.

## arm64

Return `1` if `len >= 100` (full SQLite 3 database header) and `[buf, buf + 16)` matches `"SQLite format 3\0"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 99 bytes -> `0`; valid 100-byte header -> `1`; missing NUL terminator or wrong version digit -> `0`.
