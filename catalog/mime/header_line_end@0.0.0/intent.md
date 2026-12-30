# mime/header_line_end@0.0.0

Scan an RFC 5322 §2.2.3 unfolded header block `[buf, buf + len)` to locate the end of the first logical header line.

- Folded continuation lines (`\r\n ` / `\r\n\t` / `\n ` / `\n\t`) are skipped as part of the current logical header line.
- Returns the byte offset of the terminating `\r\n` or `\n`, or `len` if no unfolded line terminator is present.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
