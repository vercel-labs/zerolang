# ansi/first_esc_off@0.0.0

## x86_64

Return the 0-based byte offset of the first ASCII ESC (`0x1b`) in `[buf, buf + len)`, or `-1` if absent.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"plain"` -> `-1`; `"\x1b[0m"` -> `0`; `"hi \x1b[1mb"` -> `3`.

## arm64

Return the 0-based byte offset of the first ASCII ESC (`0x1b`) in `[buf, buf + len)`, or `-1` if absent.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"plain"` -> `-1`; `"\x1b[0m"` -> `0`; `"hi \x1b[1mb"` -> `3`.
