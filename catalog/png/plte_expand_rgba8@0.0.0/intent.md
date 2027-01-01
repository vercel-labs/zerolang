# png/plte_expand_rgba8@0.0.0

Expands one unfiltered RFC 2083 PNG scanline of any valid `(color_type, bit_depth)` combination — including `PLTE` palette lookup and `tRNS` transparency for Types 0, 2, and 3 — into packed RGBA8 (`4 * width` bytes) across `x86_64`, `arm64`, and 16 MiB static multi-page `wasm32`.

- Signature: `(dst_rgba, dst_cap, src_row, src_len, aux_buf[1024], cfg[24]) -> pixels_written | -1`
- `aux_buf[1024]`: `[0..767]` = `PLTE` (up to `256 × RGB8`), `[768..1023]` = `tRNS` (up to 256 alpha bytes for Type 3; BE16 gray key at `[768..769]` for Type 0; BE16 RGB key at `[768..773]` for Type 2).
- `cfg[24]` (6 × little-endian `u32`): `[0] width (1..4096)`, `[4] color_type (0,2,3,4,6)`, `[8] bit_depth (1,2,4,8,16)`, `[12] plte_entries (0..256)`, `[16] trns_len (0..256)`, `[20] flags (0)`.
- Valid combinations: Type 0 (`1/2/4/8/16`-bit gray, scaled `1->*255, 2->*85, 4->*17, 16->hi_byte`), Type 2 (`8/16`-bit RGB), Type 3 (`1/2/4/8`-bit indexed `PLTE`, fails closed `-1` on `idx >= plte_entries`), Type 4 (`8/16`-bit gray+alpha), Type 6 (`8/16`-bit RGBA).
- Fails closed (`-1`) on invalid `(color_type, bit_depth)`, `width == 0 || width > 4096`, `dst_cap < width * 4`, `src_len < ceil(width * channels * bit_depth / 8)`, or out-of-range palette index.
