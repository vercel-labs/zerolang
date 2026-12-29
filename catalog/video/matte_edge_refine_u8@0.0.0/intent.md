# matte_edge_refine_u8@0.0.0

Refine one row of an 8-bit alpha matte (`width` in `0..1024`) from three adjacent input rows `row_prev[0..width)`, `row_cur[0..width)`, and `row_next[0..width)` into `dst[0..width)` using a 3x3 neighborhood with clamped horizontal borders (`xl = max(x-1, 0)`, `xr = min(x+1, width-1)`). Parameter `op` selects: `0` = 3x3 erode (min), `1` = 3x3 dilate (max), `2` = 3x3 box feather/smooth (`((sum + 4) * 7282) >> 16`, exact `round(sum / 9)` for all 9-byte sums in `[0, 2295]`). Returns `-1` if `op > 2`, else `0`. Disjoint `dst` from input rows.
