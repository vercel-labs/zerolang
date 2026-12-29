# url-arm64/percent_decode@0.0.0

Decode RFC 3986 §2.1 percent-encoded bytes (`%XX`, case-insensitive ASCII hex) from `[src, src + len)` into a disjoint caller-owned writable buffer `dst` of at least `len` bytes.

- Leaves non-`%` bytes verbatim (including `'+'`).
- Rejects truncated `%` sequences and non-hex `%XX` digits, returning `-1`.
- Returns exact decoded byte count (`0..len`) on success.
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
