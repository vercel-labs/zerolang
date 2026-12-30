# http/req_line_end@0.0.0

Validate and scan a complete RFC 9112 §3.1 HTTP/1.x request-line starting at `[buf, buf + len)`:
`method SP request-target SP "HTTP/" DIGIT "." DIGIT CRLF`.

- Requires non-empty `1*tchar` method, single `SP`, non-empty `1*VCHAR` request-target, single `SP`, exact `HTTP/D.D`, and `CRLF` (`0x0d 0x0a`).
- Rejects bare LF, leading/double spaces, CTLs/NULs, or truncated lines.
- Returns the byte offset immediately after `CRLF` (`14..len`), or `-1` on invalid/incomplete input.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
