# http/chunk_size_parse

Parse an RFC 9112 HTTP/1.1 chunk-size line prefix in `[buf, buf + len)`: 1 to 13 ASCII hex digits (`0..0x000fffffffffffff`) followed immediately by `\r\n` or `;` (chunk extension). Returns the decoded non-negative chunk size in `rax`, or `-1` on invalid syntax, overflow, or missing terminator.
