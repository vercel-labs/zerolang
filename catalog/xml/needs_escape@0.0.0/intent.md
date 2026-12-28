# xml/needs_escape@0.0.0

Return `1` if `[buf, buf + len)` contains any of the five XML/HTML escapable bytes (`'<'`, `'>'`, `'&'`, `'"'`, or `'\''`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = needs_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text 123"` -> `0`; `<`, `>`, `&`, `"`, `'` -> `1`.
