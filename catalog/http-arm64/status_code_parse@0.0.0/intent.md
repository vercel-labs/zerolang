# http-arm64/status_code_parse@0.0.0

Parse a 3-digit RFC 9110 §15 / RFC 9112 §4 HTTP status code (`100..599`) at the start of `[buf, buf + len)`.

- Returns integer status code (`100..599`), or `-1` if `len < 3`, any byte is non-digit, or the leading digit is outside `'1'..'5'`.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
