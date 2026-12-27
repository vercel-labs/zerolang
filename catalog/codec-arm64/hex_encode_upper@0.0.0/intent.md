# codec-arm64/hex_encode_upper@0.0.0

Encode `len` bytes from `[src, src + len)` into a disjoint caller-owned writable buffer `dst` (`span_bytes >= 2 * len`) as RFC 4648 §8 uppercase hexadecimal (`'0'..'9'`, `'A'..'F'`).

- Returns exact byte count written (`2 * len`, `0..4096`).
- Bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
