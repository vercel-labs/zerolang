# font/stat_axis_parse

Parse an OpenType `STAT` (Style Attributes) table header (v1.0, v1.1, or v1.2) and extract
design axis record `axis_idx` into `out[0..6]` (`u32` little-endian):
- `out[0]`: `axisTag` (big-endian 4-byte tag decoded as `u32`, e.g. `0x77676874` for `'wght'`)
- `out[1]`: `axisNameID` (`u16` zero-extended)
- `out[2]`: `axisOrdering` (`u16` zero-extended)
- `out[3]`: `designAxisCount` (`u16` zero-extended)
- `out[4]`: `axisValueCount` (`u16` zero-extended)
- `out[5]`: `elidedFallbackNameID` (`u16` zero-extended; `0` for `STAT` v1.0)

Returns `designAxisCount` (`>= 1`) on success, or `-1` without writing `out` if the header
version is unsupported (`major != 1` or `minor > 2`), `designAxisSize < 8`, `axis_idx >= designAxisCount`,
or the buffer is truncated.
