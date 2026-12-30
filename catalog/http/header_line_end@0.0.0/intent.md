# http/header_line_end@0.0.0

Validate and scan one complete RFC 9112 §5 HTTP/1.1 header field line starting at `[buf, buf + len)`:
`field-name ":" field-value CRLF`.

- Requires non-empty `1*tchar` field-name immediately followed by `':'` (rejects whitespace before `':'` and obs-fold).
- Requires every field-value byte to be `HTAB` (`0x09`), `0x20..0x7e`, or `obs-text` (`0x80..0xff`) — rejecting NUL, DEL, bare LF, and CTLs.
- Requires `CRLF` (`0x0d 0x0a`) line termination and returns the offset immediately after `CRLF` (`4..len`), or `-1` on invalid/incomplete input.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
