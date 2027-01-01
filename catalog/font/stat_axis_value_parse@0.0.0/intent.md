# font/stat_axis_value_parse

Parse the `value_idx`-th Axis Value table (Formats 1, 2, 3, or 4) from an OpenType `STAT`
table (v1.0, v1.1, or v1.2) and write 7 little-endian `u32` words into `out[0..7]` (28 bytes):
- `out[0]`: `format` (`1`, `2`, `3`, or `4`)
- `out[1]`: `flags` (`u16` zero-extended)
- `out[2]`: `valueNameID` (`u16` zero-extended)
- `out[3]`: `axisIndex` (Formats 1–3) or `axisCount` (Format 4) (`u16` zero-extended)
- `out[4]`: `value` (Formats 1, 3, Fixed 16.16), `nominalValue` (Format 2, Fixed 16.16), or byte offset of `AxisValueRecord[0]` in `buf` (Format 4)
- `out[5]`: `0` (Formats 1, 4), `rangeMinValue` (Format 2, Fixed 16.16), or `linkedValue` (Format 3, Fixed 16.16)
- `out[6]`: `0` (Formats 1, 3, 4) or `rangeMaxValue` (Format 2, Fixed 16.16)

Returns `format` (`1..4`) on success, or `-1` without writing `out` if the header, offset array,
or Axis Value table is invalid or truncated.
