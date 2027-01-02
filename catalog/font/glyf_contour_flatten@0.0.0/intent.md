# font/glyf_contour_flatten@0.0.0

Flattens TrueType quadratic B-spline glyph contours (`pts`, on-curve `flags`, `endPtsOfContours`) into closed directed line segments `(x0, y0, x1, y1)` (`4 × f32`), reconstructing implicit on-curve midpoints between consecutive off-curve control points and subdividing each quadratic Bézier arc into `steps_per_quad` (`1..16`) uniform chords.

## Signature
`(pts: ptr<u8>, flags: ptr<u8>, end_pts: ptr<u8>, params: ptr<u8>, out_edges: ptr<u8>, out_bytes: u64) -> i64`
- `pts` (`read`, `align: 4`, `4096` bytes): up to `512` `(x, y)` `f32` outline vertices (all finite, `|v| <= 1e7`).
- `flags` (`read`, `align: 1`, `512` bytes): TrueType point flags (`flags[i] & 1`: on-curve).
- `end_pts` (`read`, `align: 2`, `128` bytes): up to `64` strictly increasing `u16` inclusive contour end indices (`end_pts[num_contours - 1] == num_pts - 1`, each contour length `>= 2`).
- `params` (`read`, `align: 4`, `16` bytes): `{ num_pts: u32 (3..512), num_contours: u32 (1..64), steps_per_quad: u32 (1..16), _pad: u32 }`.
- `out_edges` (`write`, `align: 4`, `out_bytes` in `[16, 65536]`): receives `edge_count` packed 16-byte directed segments `(x0, y0, x1, y1)` directly consumable by `vec2d/scanline_aa_coverage_span`.
- Returns `edge_count` (`1..4096`) on success, `-1` on invalid parameters, `-2` on output buffer capacity overflow.
