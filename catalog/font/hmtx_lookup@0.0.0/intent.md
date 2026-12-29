# font/hmtx_lookup

Look up horizontal glyph metrics (`advanceWidth: u16`, `leftSideBearing: i16`) in an
OpenType/TrueType `hmtx` table.
- When `gid < nhm`, reads the 4-byte `longHorMetric` record at `gid * 4`.
- When `gid >= nhm`, clamps `advanceWidth` to record `nhm - 1` and reads the 2-byte
  `leftSideBearing` at `nhm * 4 + (gid - nhm) * 2`.
- Returns `((advanceWidth << 16) | (lsb & 0xffff))` (`0..0xffffffff`), or `-1` on invalid/OOB.
