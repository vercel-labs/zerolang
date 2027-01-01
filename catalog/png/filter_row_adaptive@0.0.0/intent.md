# png/filter_row_adaptive@0.0.0

Adaptive RFC 2083 PNG scanline filter encoder choosing the minimum-SAD filter among all 5 filter types (`0=None`, `1=Sub`, `2=Up`, `3=Average`, `4=Paeth`), writing `[filter_byte | filtered_bytes]` into `out_row` and returning `chosen_filter (0..4)`.

- Signature: `(out_row, out_cap, cur_row, prev_row, row_bytes, cfg[8]) -> chosen_filter | -1`
- `cfg[8]` (2 × little-endian `u32`): `[0] bpp (1..8)`, `[4] has_prev (0 or 1; when 0, upper neighbors `b = c = 0`)`.
- Scoring metric: sum of `min(v, 256 - v)` (`abs(signed_i8(v))`) over all bytes `0..row_bytes-1` for each candidate filter; ties break toward the lowest filter ID (`0 < 1 < 2 < 3 < 4`).
- Fails closed (`-1`) on `row_bytes == 0 || row_bytes > 16384`, `out_cap < row_bytes + 1 || out_cap > 65536`, `bpp == 0 || bpp > 8`, or `has_prev > 1`.
