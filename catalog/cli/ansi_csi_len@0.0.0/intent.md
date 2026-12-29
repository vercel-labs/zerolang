# cli/ansi_csi_len@0.0.0

## x86_64

Return the byte length (`>= 3`) of a leading ECMA-48 ANSI CSI escape sequence (`ESC '[' <0x30..0x3F>* <0x20..0x2F>* <0x40..0x7E>`) in `[buf, buf + len)`, or `0` if none.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = esc_len` (`0` or `3..len`).
- Edge cases: `"\x1b[31m"` -> `5`; `"\x1b[1;32mhi"` -> `7`; `"\x1b[m"` -> `3`; `"\x1b[0 q"` -> `5`; `"\x1b[31"` -> `0`; `"\x1b[ 1m"` -> `0`; `"plain"` -> `0`.

## arm64

Return the byte length (`>= 3`) of a leading ECMA-48 ANSI CSI escape sequence (`ESC '[' <0x30..0x3F>* <0x20..0x2F>* <0x40..0x7E>`) in `[buf, buf + len)`, or `0` if none.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = esc_len` (`0` or `3..len`).
- Edge cases: `"\x1b[31m"` -> `5`; `"\x1b[1;32mhi"` -> `7`; `"\x1b[m"` -> `3`; `"\x1b[0 q"` -> `5`; `"\x1b[31"` -> `0`; `"\x1b[ 1m"` -> `0`; `"plain"` -> `0`.
