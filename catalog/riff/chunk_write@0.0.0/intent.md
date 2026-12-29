# riff/chunk_write@0.0.0

Write a word-aligned RIFF (`is_be == 0`, LE size) or AIFF/IFF (`is_be == 1`, BE size) chunk (`fourcc` + 4-byte `src_len` + `src[0..src_len)` + optional `0x00` pad byte for odd `src_len`) into `dst[0..dst_cap)`.

- Validates `is_be <= 1` and `8 + ((src_len + 1) & ~1) <= dst_cap`.
- Fails closed (`-1`) without modifying `dst` if capacity is insufficient or `is_be > 1`; otherwise returns total bytes written (`8 + ((src_len + 1) & ~1)`).
