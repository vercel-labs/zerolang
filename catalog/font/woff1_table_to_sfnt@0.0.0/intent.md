# font/woff1_table_to_sfnt

Assemble one decoded WOFF 1.0 table into an OpenType/TrueType SFNT output buffer `sfnt_out[0..sfnt_cap)`.

Composes with `compress/zlib_stream_frame@0.0.0` and `compress/deflate_inflate_stream@0.0.0`
(pinned in `deps`):
- When `compLength == origLength` (uncompressed WOFF 1.0 table), pass the raw table slice from
  the WOFF buffer directly as `(table_src, src_len)`.
- When `compLength < origLength` (zlib-compressed WOFF 1.0 table), validate the RFC 1950
  wrapper via `compress/zlib_stream_frame`, inflate the raw RFC 1951 DEFLATE stream via
  `compress/deflate_inflate_stream`, verify the trailing Adler-32 via `compress/zlib_stream_frame`,
  and pass the inflated bytes as `(table_src, src_len)`.

Reads 8 little-endian `u32` fields from `meta[0..32)`:
`[flavor, num_tables, table_idx, tag, orig_checksum, sfnt_offset, orig_length, total_sfnt_size]`.
Validates all bounds and 4-byte alignments, writes the 12-byte big-endian SFNT Offset Table
header (`flavor`, `numTables`, `searchRange`, `entrySelector`, `rangeShift`) at `sfnt_out[0..12)`,
writes the 16-byte big-endian SFNT `TableRecord` at `sfnt_out[12 + table_idx * 16 ..]`, copies
`orig_length` bytes from `table_src` to `sfnt_out[sfnt_offset ..]`, and zero-pads any trailing
1..3 bytes to a 4-byte boundary.

Returns `sfnt_offset + ((orig_length + 3) & ~3)` on success, or `-1` without modifying `sfnt_out`
on invalid input.
