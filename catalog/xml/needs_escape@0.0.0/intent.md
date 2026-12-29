# xml/needs_escape@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` contains any of the five XML/HTML escapable bytes (`'<'`, `'>'`, `'&'`, `'"'`, or `'\''`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = needs_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text 123"` -> `0`; `<`, `>`, `&`, `"`, `'` -> `1`.

## arm64

Return `1` if `[buf, buf + len)` contains any of the five XML/HTML escapable bytes (`'<'`, `'>'`, `'&'`, `'"'`, or `'\''`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = needs_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text 123"` -> `0`; `<`, `>`, `&`, `"`, `'` -> `1`.
