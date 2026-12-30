# http/find_header@0.0.0

Perform a case-insensitive RFC 9110 §5.1 header field-name lookup in an HTTP/1.1 header block `[buf, buf + len)` terminated by an empty `CRLF` line, searching for `name[0..name_len)` (`1 <= name_len <= 64`, `name` readable for 64 bytes).

- Validates every preceding header line (`1*tchar ":" field-value CRLF`) against smuggling/bare LF/obs-fold/CTLs.
- On the first case-insensitive name match (ASCII letters folded), skips `':'` and any leading OWS (`SP`/`HTAB`) and returns the 0-based byte offset of the value's first byte (or of its terminating `CR` if empty).
- Returns `-1` if the header is not found before the terminating `CRLF`, if `name_len` is `0` or `> 64`, or if the header block is malformed/unterminated.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
