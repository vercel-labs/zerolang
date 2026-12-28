# lz77_copy_backref@0.0.0

Copy `match_len` (`0..258`) bytes from `buf[out_pos - dist]` to `buf[out_pos]` byte-by-byte inside `[buf, buf + cap)`, supporting overlapping RLE-style back-references (`dist < match_len`). Returns `out_pos + match_len`, or `-1` if `dist == 0`, `dist > out_pos`, `match_len > 258`, or `out_pos + match_len > cap`.
