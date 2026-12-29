# zip/local_data_off@0.0.0

## x86_64

Return the payload byte offset `30 + u16le(buf[26..28]) + u16le(buf[28..30])` (`30..131100`) for a valid PKWARE ZIP local file header (`len >= 30` and `"PK\x03\x04"`), or `-1` if short or invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `30..131100`).
- Edge cases: `<30` bytes or bad sig -> `-1`; empty filename/extra -> `30`; `fname=12, extra=16` -> `58`; max `0xffff + 0xffff` -> `131100`.

## arm64

Return the payload byte offset `30 + u16le(buf[26..28]) + u16le(buf[28..30])` (`30..131100`) for a valid PKWARE ZIP local file header (`len >= 30` and `"PK\x03\x04"`), or `-1` if short or invalid.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `30..131100`).
- Edge cases: `<30` bytes or bad sig -> `-1`; empty filename/extra -> `30`; `fname=12, extra=16` -> `58`; max `0xffff + 0xffff` -> `131100`.
