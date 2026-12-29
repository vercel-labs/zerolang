# smtp/is_end_of_data@0.0.0

## x86_64

Return `1` if `len == 3` and `[buf, buf + 3)` is exactly `".\r\n"` (RFC 5321 §4.1.1.4 SMTP DATA terminator line), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = eod` (`0 | 1`).
- Edge cases: `".\r\n"`->`1`; `".\n"` (2B), `"..\r\n"` (4B), `".\r\n "` (4B) -> `0`.

## arm64

Return `1` if `len == 3` and `[buf, buf + 3)` is exactly `".\r\n"` (RFC 5321 §4.1.1.4 SMTP DATA terminator line), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = eod` (`0 | 1`).
- Edge cases: `".\r\n"`->`1`; `".\n"` (2B), `"..\r\n"` (4B), `".\r\n "` (4B) -> `0`.
