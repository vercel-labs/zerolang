# smtp/reply_code_parse@0.0.0

## x86_64

Parse an RFC 5321 §4.2 3-digit SMTP reply code (`200..559`) at `buf[0..3]` when `len >= 4` and `buf[3]` is SP, `'-'`, or CR (`0x0d`), returning `-1` otherwise.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1 | 200..559`).
- Edge cases: `"250 OK"`->`250`; `"250-PIPELINING"`->`250`; `"250\r\n"`->`250`; `"554"` (short), `"199 x"`, `"260 x"`, `"250x"` -> `-1`.

## arm64

Parse an RFC 5321 §4.2 3-digit SMTP reply code (`200..559`) at `buf[0..3]` when `len >= 4` and `buf[3]` is SP, `'-'`, or CR (`0x0d`), returning `-1` otherwise.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1 | 200..559`).
- Edge cases: `"250 OK"`->`250`; `"250-PIPELINING"`->`250`; `"250\r\n"`->`250`; `"554"` (short), `"199 x"`, `"260 x"`, `"250x"` -> `-1`.
