# font/cmap_fmt4_lookup

Look up a Unicode BMP codepoint `cp` in an OpenType/TrueType `cmap` format 4
segment-mapping subtable `(buf, len)`.
Validates `len >= 16`, `format == 4`, `16 <= sublen <= len`, even `segCountX2` in
`2..512`, and `16 + 4 * segCountX2 <= len`. Handles both direct `idDelta` mapping
(`idRangeOffset == 0`) and indirect `glyphIdArray` mapping (`idRangeOffset != 0`).
Returns `glyph_id` (`0..65535`, `0` for unmapped or `cp > 0xffff`), or `-1` if malformed.
