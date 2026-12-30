# font/cmap_fmt12_lookup

Look up a full Unicode codepoint `cp` (`0..0x10ffff`) in an OpenType/TrueType `cmap`
format 12 segmented-coverage subtable `(buf, len)`.
Validates `len >= 16`, `format == 12`, `reserved == 0`, `numGroups <= 256`, and
`16 + numGroups * 12 <= len`. Scans `SequentialMapGroup` records `(start, end, startGlyphID)`
and returns `startGlyphID + (cp - start)` if matched, `0` (`.notdef`) if unmapped, or `-1`
if malformed.
