# font/woff1_table_dir_decode

Decode and validate the WOFF 1.0 Table Directory (W3C WOFF 1.0 §4) from `(buf, len)` into `(out, out_cap)`.

Validates the 44-byte WOFF 1.0 header (`"wOFF"`, `1 <= numTables <= 256`, `reserved == 0`,
`44 + numTables * 20 <= length <= len`, `(totalSfntSize & 3) == 0`, `totalSfntSize >= 12 + numTables * 16`,
`out_cap >= numTables * 24`), then decodes all `numTables` 20-byte big-endian `TableDirectoryEntry`
records starting at offset 44. For each entry validates strictly ascending tag order,
4-byte-aligned WOFF offset inside `[44 + numTables * 20, length]`, `compLength <= origLength`,
`offset + compLength <= length`, and cumulative 4-byte-padded SFNT offsets matching `totalSfntSize`.

Writes `numTables` × 24 bytes (6 little-endian `u32`s per table) to `out`:
`[tag, woff_offset, comp_length, orig_length, orig_checksum, sfnt_offset]`.
Returns `numTables` (`1..256`) on success, or `-1` on any malformed header or directory entry.
