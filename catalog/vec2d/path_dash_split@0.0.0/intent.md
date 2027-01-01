# vec2d/path_dash_split@0.0.0

Splits an open or closed 2D polyline into visible ("on") line segments `(x0, y0, x1, y1)` according to an SVG/Canvas dash array (`1..32` non-negative lengths) and signed `dash_offset` (normalized modulo full cycle period, with odd dash arrays automatically alternating on/off across the doubled period).

## Signature
`(pts: ptr<u8>, pts_bytes: u64, dashes: ptr<u8>, out_segs: ptr<u8>, out_bytes: u64, params: ptr<u8>) -> i64`
- `pts` (`read`, `align: 4`, `pts_bytes` in `[16, 32768]`): interleaved `(x, y)` `f32` vertices (`num_pts * 8 <= pts_bytes`).
- `dashes` (`read`, `align: 4`, `128` bytes): up to `32` `f32` dash/gap lengths (all finite `>= 0.0`, cycle sum `> 0.0`).
- `out_segs` (`write`, `align: 4`, `out_bytes` in `[16, 65536]`): receives `seg_count` packed 16-byte segments `(x0, y0, x1, y1)` (`seg_count * 16 <= out_bytes`).
- `params` (`read`, `align: 4`, `16` bytes): `{ num_pts: u32 (2..4096), num_dashes: u32 (1..32), dash_offset: f32 (finite), flags: u32 (0=open, 1=closed) }`.
- Returns `seg_count` (`0..4096`) on success, `-1` on invalid parameters, `-2` on output buffer capacity overflow.
