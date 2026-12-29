# resp/crlf_off@0.0.0

## x86_64

Return the 0-based byte offset of the first `"\r\n"` (`0x0d 0x0a`) RESP frame terminator in `[buf, buf + len)`, or `-1` if absent.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `0..len-2`).
- Edge cases: `""` -> `-1`; `"+OK\r\n"` -> `3`; `"\r\r\n"` -> `1`; `"+OK\n"` -> `-1`; `"+OK\r"` -> `-1`.

## arm64

Return the 0-based byte offset of the first `"\r\n"` (`0x0d 0x0a`) RESP frame terminator in `[buf, buf + len)`, or `-1` if absent.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `0..len-2`).
- Edge cases: `""` -> `-1`; `"+OK\r\n"` -> `3`; `"\r\r\n"` -> `1`; `"+OK\n"` -> `-1`; `"+OK\r"` -> `-1`.
