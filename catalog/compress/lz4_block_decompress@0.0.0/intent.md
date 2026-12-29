# lz4_block_decompress@0.0.0

Decompress one LZ4 raw block from `src[0..src_len)` into `dst[0..buf_cap)`, where both disjoint buffers have declared span `buf_cap` (`0..4096`) and `src_len <= buf_cap`. Handles extended literal and match lengths (`+ 255` runs, capped at `4096`), overlapping byte-by-byte back-references (`offset >= 1`), and block termination at `src_pos == src_len` after either literals or a completed match. Returns decoded byte count (`0..buf_cap`), or `-1` on `src_len > buf_cap`, truncation, invalid offset (`0` or `> dst_pos`), or `buf_cap` overflow.
