# rast/tri_raster_depth_only@0.0.0

Watertight top-left Pineda `16×16` tile depth-only triangle rasterizer (zero cracks / zero double-draws on shared edges). Accepts 3 triangle vertices in Q4 sub-pixel screen coordinates (`[-32768..+32767]`, `z ∈ [0..65535]`), applies the exact top-left fill rule (`dy < 0 || (dy == 0 && dx > 0)`), computes exact integer barycentric depth `z = floor((w0*z0 + w1*z1 + w2*z2) / area2)` via division-free binary long division, and updates `zbuf` (`16×16 × u16`) on strict `<` depth test.

## Signature
`(tri: ptr<u8>, tile_xy: u64, zbuf: ptr<u8>) -> i64`
- `tri` (`read`, `align: 4`, `48` bytes = `3 × (i32 x_q4, i32 y_q4, u32 z16, u32 pad)`): coordinates in `[-32768..+32767]`, `z16 ∈ [0..65535]`.
- `tile_xy`: packed `(tile_x & 0xffff) | ((tile_y & 0xffff) << 16)` with `tile_x, tile_y ∈ [0..2047]`.
- `zbuf` (`readwrite`, `align: 2`, `512` bytes): `16×16 × u16` tile depth buffer.
- Returns count of depth-passing pixels written (`0..256`; returns `0` for back-facing/degenerate triangles), or `-1` on out-of-range coordinates/depth/tile origin.
