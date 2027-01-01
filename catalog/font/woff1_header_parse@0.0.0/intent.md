# font/woff1_header_parse

Parse and validate the 44-byte WOFF 1.0 container header (W3C WOFF 1.0 §3) from `(buf, len)`.
Validates `len >= 44`, `"wOFF"` signature (`0x774f4646`), `numTables >= 1`, `reserved == 0`,
`44 + numTables * 20 <= length <= len`, `totalSfntSize >= 12 + numTables * 16`,
`(totalSfntSize & 3) == 0`, and valid metadata/private block bounds inside `[44 + numTables * 20, length]`.
Writes 10 little-endian `u32` fields to `out`:
`[flavor, length, numTables, totalSfntSize, version, metaOffset, metaLength, metaOrigLength, privOffset, privLength]`
(where `version = (majorVersion << 16) | minorVersion`) and returns `numTables` (`1..65535`),
or `-1` without modifying `out` on invalid input.
