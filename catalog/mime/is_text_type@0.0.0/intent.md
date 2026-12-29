# mime/is_text_type@0.0.0

## x86_64

Return `1` if MIME media type `[buf, buf + len)` starts with ASCII case-insensitive `"text/"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_text` (`0 | 1`).
- Edge cases: `"text/plain"` -> `1`; `"TEXT/HTML"` -> `1`; `"TeXt/"` -> `1`; `"text"` -> `0`; `"application/json"` -> `0`; `""` -> `0`.

## arm64

Return `1` if MIME media type `[buf, buf + len)` starts with ASCII case-insensitive `"text/"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_text` (`0 | 1`).
- Edge cases: `"text/plain"` -> `1`; `"TEXT/HTML"` -> `1`; `"TeXt/"` -> `1`; `"text"` -> `0`; `"application/json"` -> `0`; `""` -> `0`.
