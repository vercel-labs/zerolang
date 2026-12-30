# font/loca_glyph_span

Look up a glyph's byte offset and byte length in a TrueType `loca` table.
- `fmt = 0` (short format): big-endian `u16` entries multiplied by 2.
- `fmt = 1` (long format): big-endian `u32` entries.
- Returns `((offset & 0xffffffff) << 32) | length` when `offset < 2^31` and `end >= offset`,
  or `-1` on invalid `fmt`, out-of-bounds `gid`, or decreasing offsets.
