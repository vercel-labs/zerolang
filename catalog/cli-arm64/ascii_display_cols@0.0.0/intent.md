# cli-arm64/ascii_display_cols@0.0.0

Count visible printable ASCII display columns (`0x20..0x7E`) in `[buf, buf + len)`, skipping ANSI CSI escape sequences and ignoring control characters.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = cols`.
- Edge cases: `""` -> `0`; `"hello"` -> `5`; `"\x1b[31mhello\x1b[0m"` -> `5`; `"\x1b[1;32mOK\x1b[m\n"` -> `2`; `"\t\r\n"` -> `0`.
