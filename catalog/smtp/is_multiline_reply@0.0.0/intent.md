# smtp/is_multiline_reply@0.0.0

## x86_64

Return `1` if `len >= 4` and `[buf, buf + 4)` is a valid RFC 5321 §4.2.1 multiline SMTP reply continuation prefix (`200..559` followed by `'-'`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = cont` (`0 | 1`).
- Edge cases: `"250-STARTTLS"`->`1`; `"250 OK"` (final line)->`0`; `"260-x"` (invalid second digit)->`0`; `<4` bytes->`0`.

## arm64

Return `1` if `len >= 4` and `[buf, buf + 4)` is a valid RFC 5321 §4.2.1 multiline SMTP reply continuation prefix (`200..559` followed by `'-'`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = cont` (`0 | 1`).
- Edge cases: `"250-STARTTLS"`->`1`; `"250 OK"` (final line)->`0`; `"260-x"` (invalid second digit)->`0`; `<4` bytes->`0`.
