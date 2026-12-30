# http/status_line_code@0.0.0

Validate a complete RFC 9112 §4 HTTP/1.x status-line starting at `[buf, buf + len)` and return its status code (`100..599`), or `-1` on invalid/incomplete input.

- Format: `"HTTP/" DIGIT "." DIGIT SP 3DIGIT [SP *(HTAB / SP / VCHAR / obs-text)] CRLF` (with first status digit `'1'..'5'`).
- Rejects malformed HTTP version, non-3-digit or out-of-range status codes, bare LF, CTL/NUL/DEL in reason-phrase, and missing `CRLF`.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
