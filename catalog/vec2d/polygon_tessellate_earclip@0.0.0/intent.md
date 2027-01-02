# vec2d/polygon_tessellate_earclip@0.0.0

Triangulates a simple 2D polygon (`3..256` vertices, convex or concave, CCW or CW winding) into `num_verts - 2` counter-clockwise triangle index triples `(i0, i1, i2)` (`u16`) using bounded ear-clipping.

## Signature
`(verts: ptr<u8>, num_verts: u64, out_tris: ptr<u8>, out_bytes: u64, scratch: ptr<u8>) -> i64`
- `verts` (`read`, `align: 4`, `2048` bytes): up to `256` interleaved `(x, y)` `f32` vertices (all finite, `|v| <= 1e7`).
- `num_verts`: integer in `[3, 256]`.
- `out_tris` (`write`, `align: 2`, `out_bytes` in `[6, 1536]`): receives `num_verts - 2` packed 6-byte `(u16, u16, u16)` CCW index triples (`(num_verts - 2) * 6 <= out_bytes`).
- `scratch` (`readwrite`, `align: 2`, `512` bytes): active vertex index ring (`u16[256]`).
- Returns `num_verts - 2` (`1..254`) on success, or `-1` on invalid parameters / zero-area / non-simple (no valid ear) polygons.
