# http-arm64/find_crlf@0.0.0

Scan `[buf, buf + len)` for the first RFC 9110 / HTTP/1.x `CRLF` (`\r\n`, bytes `0x0D 0x0A`) line delimiter.

- Returns the 0-based byte offset of the `\r` (`0..len-2`) if found, or `-1` if absent.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
