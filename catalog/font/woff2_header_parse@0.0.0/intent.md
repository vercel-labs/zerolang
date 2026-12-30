# font/woff2_header_parse

Parse and validate the 48-byte WOFF2 container header (W3C WOFF2 §4) from `(buf, len)`.
Validates `len >= 48`, `"wOF2"` signature (`0x774f4632`), `48 <= length <= len`,
`numTables >= 1`, `reserved == 0`, `totalSfntSize >= 12`, and `1 <= totalCompressedSize <= length - 48`.
Writes 8 little-endian `u32` fields to `out`:
`[flavor, numTables, totalSfntSize, totalCompressedSize, metaOffset, metaLength, privOffset, privLength]`
and returns `numTables` (`1..65535`), or `-1` without writing `out` on invalid input.
