# png/chunk_type_valid@0.0.0

## x86_64

Return `1` if `len >= 4` and all 4 bytes `[buf, buf + 4)` are ASCII letters `[A-Za-z]` (RFC 2083 §3.3 PNG chunk type), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<4` bytes -> `0`; `IHDR`, `tEXt`, `sRGB` -> `1`; digits (`tEX1`), underscore, NUL -> `0`.

## arm64

Return `1` if `len >= 4` and all 4 bytes `[buf, buf + 4)` are ASCII letters `[A-Za-z]` (RFC 2083 §3.3 PNG chunk type), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<4` bytes -> `0`; `IHDR`, `tEXt`, `sRGB` -> `1`; digits (`tEX1`), underscore, NUL -> `0`.
