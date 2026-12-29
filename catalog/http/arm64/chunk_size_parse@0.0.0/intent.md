# http-arm64/chunk_size_parse@0.0.0

Parse an RFC 9112 HTTP/1.1 chunk-size line prefix in `[buf, buf + len)`: 1 to 13 ASCII hex digits (`0..0x000fffffffffffff`) followed immediately by `\r\n` or `;` (chunk extension). Returns the decoded non-negative chunk size in `x0`, or `-1` on invalid syntax, overflow, or missing terminator.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `chunk_size`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 152 bytes.
- Parity counterpart of `http/chunk_size_parse@0.0.0`.
