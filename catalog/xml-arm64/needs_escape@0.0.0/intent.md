# xml-arm64/needs_escape@0.0.0

Return `1` if `[buf, buf + len)` contains any of the five XML/HTML escapable bytes (`'<'`, `'>'`, `'&'`, `'"'`, or `'\''`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = needs_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text 123"` -> `0`; `<`, `>`, `&`, `"`, `'` -> `1`.
