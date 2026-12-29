# toml/literal_str_end@0.0.0

## x86_64

Scan a TOML v1.0.0 single-quoted literal string starting at `buf[0] == '\''` within `[buf, buf + len)` (no backslash escaping; allowing HTAB, `0x20..0x7E`, and non-ASCII `0x80..0xFF`; rejecting control bytes other than HTAB and DEL `0x7F`) and return the byte offset of the closing `'\''`, or `-1` if malformed or unterminated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`-1` or `1..len-1`).
- Edge cases: `"''"` -> `1`; `"'C:\\Users\\a'"` -> `11` (backslashes are literal); `"'a\tb'"` -> `4`; `"'a\nb'"` -> `-1`; `"'unclosed"` -> `-1`.

## arm64

Scan a TOML v1.0.0 single-quoted literal string starting at `buf[0] == '\''` within `[buf, buf + len)` (no backslash escaping; allowing HTAB, `0x20..0x7E`, and non-ASCII `0x80..0xFF`; rejecting control bytes other than HTAB and DEL `0x7F`) and return the byte offset of the closing `'\''`, or `-1` if malformed or unterminated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `1..len-1`).
- Edge cases: `"''"` -> `1`; `"'C:\\Users\\a'"` -> `11` (backslashes are literal); `"'a\tb'"` -> `4`; `"'a\nb'"` -> `-1`; `"'unclosed"` -> `-1`.
