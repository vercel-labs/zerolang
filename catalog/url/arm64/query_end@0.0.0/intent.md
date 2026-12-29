# url-arm64/query_end@0.0.0

Scan the end offset of an RFC 3986 §3.4 URI query component in `[buf, buf + len)`, stopping before `'#'` (`0x23`) or EOF.

- Rejects control bytes, space (`<= 0x20`), DEL (`0x7F`), and non-ASCII bytes (`>= 0x80`), returning `-1`.
- Returns query byte length (`0..len`) on success.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
