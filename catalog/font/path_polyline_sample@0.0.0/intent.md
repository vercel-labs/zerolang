# font/path_polyline_sample

Sample position `(x, y)` (24.8 fixed-point `i32`) and normalized unit tangent `(tx, ty)`
(`F2DOT14`, length `16384`) at arc-length distance `dist_q8` (`u32`) along a 2D polyline
`pts[0..num_pts]` (`2 <= num_pts <= 256`, interleaved `[x_q8: i32, y_q8: i32]`) for text-on-a-path
glyph placement and rotation.
Uses exact 64-bit integer restoring square root for Euclidean segment lengths.
Writes `[x, y, tx, ty]` (`4 × i32`) to `out` and returns `1` if sampled on the path,
`0` if clamped to the end of the path, or `-1` without writing `out` if `num_pts < 2 || num_pts > 256`.
