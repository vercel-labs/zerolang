# geom/earcut_triangulate@0.0.0

Exact integer ear-clipping triangulator for simple 2D polygons (`3..64` vertices in signed `i32` coordinates `[-2^29, +2^29]`), using overflow-free 64-bit signed cross products for winding detection, automatic CW→CCW normalization, strict convexity checks, and empty-ear containment tests.

## Signature
`(verts: ptr<u8>, n_verts: u64, work: ptr<u8>, out_tris: ptr<u8>) -> i64`
- `verts` (`read`, `align: 4`, `512` bytes): `n_verts` pairs `(i32 x, i32 y)` in `[-2^29, +2^29]`.
- `n_verts`: `3..64`.
- `work` (`readwrite`, `align: 4`, `256` bytes): `64 × u32` active-vertex ring buffer.
- `out_tris` (`write`, `align: 4`, `768` bytes): up to `62` CCW triangle index triples `(u32 i0, u32 i1, u32 i2)`.
- Returns triangle count (`n_verts - 2`) on success, or `-1` on invalid input, zero-area, or non-simple / ear-stuck polygons.
