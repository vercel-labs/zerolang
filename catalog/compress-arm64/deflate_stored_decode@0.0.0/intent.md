# compress-arm64/deflate_stored_decode@0.0.0

Validate and decode one RFC 1951 §3.2.4 stored DEFLATE block from `[src, src + src_len)` into disjoint `[dst, dst + src_len)`. Returns decoded payload length (`0..src_len-5`), or `-1` without modifying `dst` on invalid header, bad NLEN, or truncation.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `dst`, `x1` = `src`, `x2` = `src_len` -> `x0` = `out_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 136 bytes.
- Parity counterpart of `compress/deflate_stored_decode@0.0.0`.
