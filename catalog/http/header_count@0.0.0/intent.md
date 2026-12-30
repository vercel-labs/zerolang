# http/header_count@0.0.0

Validate and count all RFC 9112 §5 HTTP/1.1 header field lines in `[buf, buf + len)` up to and including the terminating empty `CRLF` line.

- Returns `0` for an empty header block (`"\r\n..."`), or `N` for `N` valid header lines followed by `"\r\n"`.
- Rejects malformed field names, whitespace before `':'`, obs-fold, bare LF, NUL/DEL/CTL bytes in field values, and unterminated header blocks (`-1`).
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
