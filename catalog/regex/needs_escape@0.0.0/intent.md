# regex/needs_escape@0.0.0

## x86_64

Return `1` if literal text `[buf, buf + len)` contains any of the 14 standard regex metacharacters (requiring escaping before interpolation into a regex), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = needs_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"hello_world-123"` -> `0`; `"file.txt"`, `"a+b"`, `"x|y"`, `"a\\b"` -> `1`.

## arm64

Return `1` if literal text `[buf, buf + len)` contains any of the 14 standard regex metacharacters (requiring escaping before interpolation into a regex), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = needs_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"hello_world-123"` -> `0`; `"file.txt"`, `"a+b"`, `"x|y"`, `"a\\b"` -> `1`.
