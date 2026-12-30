# font/glyf_header_parse

Parse the 10-byte TrueType `glyf` glyph header (`numberOfContours`, `xMin`, `yMin`, `xMax`, `yMax`,
all big-endian signed `i16`), validate `len >= 10 && xMin <= xMax && yMin <= yMax`, store the 5
sign-extended `i32` values into `out[0..5]`, and return `numberOfContours` (`>= 0` simple glyph,
`< 0` compound glyph). Returns `-32769` without writing `out` on invalid input.
