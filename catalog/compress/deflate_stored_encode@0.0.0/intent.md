# compress/deflate_stored_encode

Encode `[src, src + src_len)` (`src_len <= 4091`) into a final RFC 1951 §3.2.4 stored DEFLATE block (`0x01`, `u16le(LEN)`, `u16le(~LEN)`, payload bytes) in disjoint `[dst, dst + src_len + 5)`. Returns `src_len + 5`.
