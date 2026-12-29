# mime/quoted_str_end@0.0.0

## x86_64

Scan an RFC 9110 §5.6.4 / RFC 2045 quoted-string starting at `buf[0] == '"'` within `[buf, buf + len)` (handling backslash `quoted-pair` escapes, allowing RFC 9110 `obs-text` (`0x80..0xFF`), and rejecting control bytes other than HTAB and DEL (`0x7F`)) and return the byte offset of the closing `'"'`, or `-1` if malformed or unterminated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`-1` or `1..len-1`).
- Edge cases: `"\"\""` -> `1`; `"\"utf-8\""` -> `6`; `"\"a\\\"b\""` -> `5`; `"\"a\\\\\""` -> `4`; unterminated or trailing `\` -> `-1`; embedded LF/NUL -> `-1`.

## arm64

Scan an RFC 9110 §5.6.4 / RFC 2045 quoted-string starting at `buf[0] == '"'` within `[buf, buf + len)` (handling backslash `quoted-pair` escapes, allowing RFC 9110 `obs-text` (`0x80..0xFF`), and rejecting control bytes other than HTAB and DEL (`0x7F`)) and return the byte offset of the closing `'"'`, or `-1` if malformed or unterminated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `1..len-1`).
- Edge cases: `"\"\""` -> `1`; `"\"utf-8\""` -> `6`; `"\"a\\\"b\""` -> `5`; `"\"a\\\\\""` -> `4`; unterminated or trailing `\` -> `-1`; embedded LF/NUL -> `-1`.
