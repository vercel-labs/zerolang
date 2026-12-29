# csv/unquoted_field_end@0.0.0

## x86_64

Scan an RFC 4180 unquoted CSV field in `[buf, buf + len)` and return the byte offset of the first delimiter (`','`, CR `0x0D`, or LF `0x0A`) or `len` if none; return `-1` if a stray `'"'` appears inside the unquoted field.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = end_off` (`-1` or `0..len`).
- Edge cases: `""` -> `0`; `",b"` -> `0`; `"abc,def"` -> `3`; `"abc\r\n"` -> `3`; `"abc"` -> `3`; `"ab\"c,d"` -> `-1`.

## arm64

Scan an RFC 4180 unquoted CSV field in `[buf, buf + len)` and return the byte offset of the first delimiter (`','`, CR `0x0D`, or LF `0x0A`) or `len` if none; return `-1` if a stray `'"'` appears inside the unquoted field.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `0..len`).
- Edge cases: `""` -> `0`; `",b"` -> `0`; `"abc,def"` -> `3`; `"abc\r\n"` -> `3`; `"abc"` -> `3`; `"ab\"c,d"` -> `-1`.
