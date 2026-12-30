# font/gvar_tuple_scalar

Compute the OpenType `gvar` / `ItemVariationStore` region scalar in `F2DOT14` (`0..16384`)
for a normalized axis coordinate `coord` against a tuple region `(peak, start, end)`, all in
`F2DOT14` (`[-16384, +16384]`).
- Returns `-1` if the region or coordinate is invalid (`start > peak`, `peak > end`, or outside `[-16384, 16384]`).
- Returns `16384` if `peak == 0` (axis uninvolved) or `coord == peak`.
- Returns `0` if `coord <= start` or `coord >= end`.
- Otherwise linearly interpolates on `(start, peak)` or `(peak, end)`.
