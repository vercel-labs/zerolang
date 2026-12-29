# unfilter_row@0.0.0

Reconstruct one RFC 2083 §6 PNG scanline `cur[0..row_bytes)` in place from `prev[0..row_bytes)` using `bpp` (`1..8`), `filter_type` (`0`=None, `1`=Sub, `2`=Up, `3`=Average, `4`=Paeth), and contract precondition `row_bytes` in `0..4096`. Returns `0` on success, or `-1` if `filter_type > 4`, `bpp == 0`, or `bpp > 8` without writing `cur`.
