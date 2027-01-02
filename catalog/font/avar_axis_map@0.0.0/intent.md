# font/avar_axis_map@0.0.0

Maps a normalized F2Dot14 variation axis coordinate (`-16384..+16384`, representing `[-1.0, +1.0]`) through the `axis_idx`-th `SegmentMaps` table of an OpenType `avar` (Axis Variations) table using exact piecewise-linear interpolation.

## Signature
`(avar: ptr<u8>, avar_len: u64, axis_idx: u64, coord_biased: u64) -> i64`
- `avar` (`read`, `align: 1`, `avar_len` in `[8, 4096]`): raw OpenType `avar` table bytes.
- `axis_idx`: zero-based axis index (`0..axisCount - 1`, max `15`).
- `coord_biased`: unsigned biased F2Dot14 coordinate in `[0, 32768]` (`coord_f2d14 = coord_biased - 16384`, so `0 = -1.0`, `16384 = 0.0`, `32768 = +1.0`).
- Returns mapped signed F2Dot14 coordinate in `[-16384, +16384]`, or `-32768` on invalid/truncated table or out-of-range arguments.
