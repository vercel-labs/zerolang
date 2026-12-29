# ansi/csi_seq_len@0.0.0

## x86_64

Return the total byte length of a complete ECMA-48 §5.4 CSI escape sequence (`ESC '['` + parameter bytes `0x30..0x3f`* + intermediate bytes `0x20..0x2f`* + final byte `0x40..0x7e`) at `[buf, buf + len)`, or `0` if invalid or incomplete.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = seq_len` (`0` or `3..len`).
- Edge cases: `"\x1b[m"` -> `3`; `"\x1b[38;5;196mtext"` -> `11`; `"\x1b[?25h"` -> `6`; `"\x1b[1 q"` (intermediate SP) -> `5`; `"\x1b[ 1m"` (param after intermediate) -> `0`; `"\x1b[31"` (truncated) -> `0`.

## arm64

Return the total byte length of a complete ECMA-48 §5.4 CSI escape sequence (`ESC '['` + parameter bytes `0x30..0x3f`* + intermediate bytes `0x20..0x2f`* + final byte `0x40..0x7e`) at `[buf, buf + len)`, or `0` if invalid or incomplete.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = seq_len` (`0` or `3..len`).
- Edge cases: `"\x1b[m"` -> `3`; `"\x1b[38;5;196mtext"` -> `11`; `"\x1b[?25h"` -> `6`; `"\x1b[1 q"` (intermediate SP) -> `5`; `"\x1b[ 1m"` (param after intermediate) -> `0`; `"\x1b[31"` (truncated) -> `0`.
