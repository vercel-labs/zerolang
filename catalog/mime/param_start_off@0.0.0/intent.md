# mime/param_start_off@0.0.0

## x86_64

Return the 0-based byte offset of the first `';'` (`0x3B`) MIME parameter delimiter in `[buf, buf + len)`, or `len` if none is present.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = param_off` (`0..len`).
- Edge cases: `""` -> `0`; `"text/html; charset=utf-8"` -> `9`; `"application/json"` -> `16`; `";a=1"` -> `0`.

## arm64

Return the 0-based byte offset of the first `';'` (`0x3B`) MIME parameter delimiter in `[buf, buf + len)`, or `len` if none is present.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = param_off` (`0..len`).
- Edge cases: `""` -> `0`; `"text/html; charset=utf-8"` -> `9`; `"application/json"` -> `16`; `";a=1"` -> `0`.
