# vec2d/polygon_boolean_clip@0.0.0

Clips a simple 2D subject polygon (`3..128` vertices, convex or concave) against a convex 2D clip polygon (`3..64` vertices, CCW or CW winding) using exact Sutherland–Hodgman half-plane clipping, outputting the intersection polygon vertices.

## Signature
`(subj: ptr<u8>, subj_n: u64, clip: ptr<u8>, clip_n: u64, out_pts: ptr<u8>, scratch: ptr<u8>) -> i64`
- `subj` (`read`, `align: 4`, `1024` bytes): up to `128` interleaved `(x, y)` `f32` vertices (`subj_n` in `[3, 128]`).
- `clip` (`read`, `align: 4`, `512` bytes): up to `64` interleaved `(x, y)` `f32` convex clip vertices (`clip_n` in `[3, 64]`).
- `out_pts` (`write`, `align: 4`, `2048` bytes): receives up to `256` clipped `(x, y)` `f32` vertices (`0` if disjoint, `3..256` if non-empty).
- `scratch` (`readwrite`, `align: 4`, `4096` bytes): ping-pong vertex double buffer (`2 × 256 × 8` bytes).
- Returns `out_n` (`0` or `3..256`) on success, `-1` on invalid parameters / zero-area clip polygon, `-2` on vertex buffer capacity overflow (`> 256`).
