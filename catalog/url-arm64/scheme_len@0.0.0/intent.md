# url-arm64/scheme_len@0.0.0

Scan an RFC 3986 §3.1 URI scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`) followed by `':'` (`0x3A`) at the start of `[buf, buf + len)`.

- Returns the 0-based byte offset of `':'` (`1..len-1`, i.e., scheme length), or `-1` if empty, missing `':'`, starting with a non-letter, or containing an illegal scheme byte.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
