# compress/deflate_stored_decode

Validate and decode one RFC 1951 §3.2.4 stored DEFLATE block from `[src, src + src_len)` into disjoint `[dst, dst + src_len)`. Returns decoded payload length (`0..src_len-5`), or `-1` without modifying `dst` on invalid header, bad NLEN, or truncation.
