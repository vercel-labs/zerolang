# ansi/has_escape@0.0.0

Return `1` if `[buf, buf + len)` contains an ASCII ESC byte (`0x1b`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = has_esc` (`0 | 1`).
- Edge cases: `""` -> `0`; `"plain text"` -> `0`; `"\x1b[31mred"` -> `1`; `"ok\x1b"` -> `1`.
