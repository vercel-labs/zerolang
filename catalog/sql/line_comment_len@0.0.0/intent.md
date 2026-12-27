# sql/line_comment_len@0.0.0

If `[buf, buf + len)` starts with an ANSI SQL single-line comment `"--"`, return its byte length up to (not including) the first CR (`0x0D`) or LF (`0x0A`), or `len` if running to EOF; return `0` otherwise.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = comment_len` (`0` or `2..len`).
- Edge cases: `""` -> `0`; `"-x"` -> `0`; `"--"` -> `2`; `"-- note\nSELECT"` -> `7`; `"-- note\r\n"` -> `7`; `"-- eof"` -> `6`.
