# gzip/header_end_off@0.0.0

Parse a complete RFC 1952 §2.3.1 GZIP member header starting at `buf[0..len)`:

- Validates `len >= 10`, `ID1 = 0x1f`, `ID2 = 0x8b`, `CM = 0x08` (DEFLATE), and `FLG <= 0x1f`.
- Skips optional `FEXTRA` (`FLG & 0x04`, 2-byte LE `XLEN` + `XLEN` bytes), NUL-terminated `FNAME` (`FLG & 0x08`), NUL-terminated `FCOMMENT` (`FLG & 0x10`), and 2-byte `FHCRC` (`FLG & 0x02`).
- Returns the 0-based byte offset where the DEFLATE payload begins (`10..len`), or `-1` if invalid or truncated.
- Bounded loops (`<= len` iterations), zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
