# font/kern_fmt0_lookup

Look up the signed `i16` kerning adjustment for glyph pair `(left_gid, right_gid)` in a
TrueType/OpenType `kern` format 0 subtable body `(buf, len)` (starting at `nPairs`).
Validates `len >= 8`, `nPairs <= 512`, and `8 + nPairs * 6 <= len`.
Returns the sign-extended `i16` kerning value if found, `0` if the pair is absent,
or `-32769` if the subtable is malformed.
