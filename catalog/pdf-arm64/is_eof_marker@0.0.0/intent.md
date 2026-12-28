# pdf-arm64/is_eof_marker@0.0.0

Return `1` if `len >= 5` and `[buf, buf + 5)` matches the ISO 32000-1 §7.5.5 PDF end-of-file marker `"%%EOF"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"%%EO"` -> `0`; `"%%EOF"` / `"%%EOF\r\n"` -> `1`; `"%EOF"` or lowercase `"%%eof"` -> `0`.
