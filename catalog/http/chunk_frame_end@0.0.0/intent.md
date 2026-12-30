# http/chunk_frame_end@0.0.0

Validate and advance past one complete RFC 9112 §7.1 HTTP/1.1 chunked transfer-coding frame starting at `[buf, buf + len)`.

- Header format: `1*HEXDIG [ ";" chunk-ext ] CRLF` (up to 12 hex digits, chunk size `<= len`).
- For `size == 0` (`last-chunk`), returns the offset immediately after its header `CRLF` (`3..len`).
- For `size > 0`, verifies that `size` payload bytes followed by a trailing `CRLF` fit in `[buf, buf + len)`, and returns the offset immediately after the trailing `CRLF` (`6..len`).
- Rejects empty/malformed hex sizes, bare LF, CTL/NUL/DEL in chunk extensions, truncated payloads, and missing trailing `CRLF` (`-1`).
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
