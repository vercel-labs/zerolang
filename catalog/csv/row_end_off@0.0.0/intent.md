# csv/row_end_off@0.0.0

## x86_64

Return the byte offset of the first unquoted CR (`0x0D`) or LF (`0x0A`) ending the first RFC 4180 CSV record in `[buf, buf + len)` (ignoring CR/LF inside quoted fields), or `len` if the record ends cleanly at EOF, or `-1` if EOF is reached with an unclosed double-quote.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`-1` or `0..len`).
- Edge cases: `""` -> `0`; `"a,b\r\nc,d"` -> `3`; `"\"a\nb\",c\nd"` -> `8`; `"a,b"` -> `3`; `"\"a\nb"` -> `-1`.

## arm64

Return the byte offset of the first unquoted CR (`0x0D`) or LF (`0x0A`) ending the first RFC 4180 CSV record in `[buf, buf + len)` (ignoring CR/LF inside quoted fields), or `len` if the record ends cleanly at EOF, or `-1` if EOF is reached with an unclosed double-quote.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `0..len`).
- Edge cases: `""` -> `0`; `"a,b\r\nc,d"` -> `3`; `"\"a\nb\",c\nd"` -> `8`; `"a,b"` -> `3`; `"\"a\nb"` -> `-1`.
