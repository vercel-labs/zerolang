# compress-arm64/deflate_stored_encode@0.0.0

Encode `[src, src + src_len)` (`src_len <= 4091`) into a final RFC 1951 §3.2.4 stored DEFLATE block (`0x01`, `u16le(LEN)`, `u16le(~LEN)`, payload bytes) in disjoint `[dst, dst + src_len + 5)`. Returns `src_len + 5`.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `dst`, `x1` = `src`, `x2` = `src_len` -> `x0` = `out_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 80 bytes.
- Parity counterpart of `compress/deflate_stored_encode@0.0.0`.
