# font/avar_segment_map_apply

Apply an OpenType `avar` v1.0 axis segment map from raw `avar` table bytes (`buf`, `len`)
for `axis_idx` (`0..63`) to a normalized `F2DOT14` coordinate `coord` (`i32` in `[-16384, +16384]`).

Walks `axis_idx` preceding `SegmentMaps` tables, validates `pairCount <= 256` and table bounds,
returns `coord` unchanged if `pairCount < 2`, clamps outside `[from[0], from[last]]`, and
linearly interpolates interior segments via `to0 + ((coord - from0) * (to1 - to0)) / (from1 - from0)`
(signed 64-bit truncating division, matching `font/fvar_axis_normalize` and `font/gvar_tuple_scalar`).
Returns `-32769` on invalid or truncated `avar` tables, `axis_idx >= axisCount`, `pairCount > 256`,
or `|coord| > 16384`.
