# url-arm64/query_decode@0.0.0

Decode `query-string (+ as space, %XX)` bytes from `[src, src + len)` into a disjoint caller-owned writable buffer `dst` of at least `len` bytes.

- Maps `'+'` (`0x2B`) to ASCII space (`0x20`) and decodes `%XX` (case-insensitive ASCII hex) sequences into raw bytes.
- Rejects truncated `%` sequences and non-hex `%XX` digits, returning `-1`.
- Returns exact decoded byte count (`0..len`) on success.
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
