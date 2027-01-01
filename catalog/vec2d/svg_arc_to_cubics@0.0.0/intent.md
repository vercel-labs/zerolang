# vec2d/svg_arc_to_cubics@0.0.0

Converts a W3C SVG 1.1 Appendix F.6 elliptical arc `(x1, y1, rx, ry, x_rot_deg, large_arc, sweep, x2, y2)` into `0..4` cubic Bézier segments (each spanning at most `90°`, with exact snapped start/end coordinates).

## Signature
`(params: ptr<u8>, out_cubics: ptr<u8>) -> i64`
- `params` (`read`, `align: 4`, `36` bytes): `{ x1: f32, y1: f32, rx: f32, ry: f32, x_rot_deg: f32, large_arc: u32 (0|1), sweep: u32 (0|1), x2: f32, y2: f32 }` (all floats finite, `|x_rot_deg| <= 1e9`, `|coords| <= 1e12`).
- `out_cubics` (`write`, `align: 4`, `128` bytes): up to `4` packed 32-byte cubic Bézier segments `(p0x, p0y, p1x, p1y, p2x, p2y, p3x, p3y)` (`8 × f32` each).
- Returns `n_segs` (`0` for coincident endpoints, `1` for degenerate `rx == 0 || ry == 0` line segment, `1..4` for elliptical arcs), or `-1` on invalid parameters.
