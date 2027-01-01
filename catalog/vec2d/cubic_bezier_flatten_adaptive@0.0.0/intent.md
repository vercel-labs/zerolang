# vec2d/cubic_bezier_flatten_adaptive@0.0.0

Adaptively flattens a 2D cubic Bézier curve `(P0, P1, P2, P3)` into a monotonic polyline of `(x, y)` `f32` points within tolerance `tol` using iterative de Casteljau subdivision and the exact chord-flatness bound `max(|3*P1 - 2*P0 - P3|^2, |3*P2 - 2*P3 - P0|^2) <= 16 * tol^2` (depth capped at `12`).

## Signature
`(ctrl: ptr<u8>, out_pts: ptr<u8>, out_bytes: u64, scratch: ptr<u8>) -> i64`
- `ctrl` (`read`, 36 bytes, `align: 4`): `p0x, p0y, p1x, p1y, p2x, p2y, p3x, p3y, tol` (`9 × f32`, finite, `tol` strictly in `(0.0, 1e6]`).
- `out_pts` (`write`, `out_bytes` bytes in `[16, 32768]`, `align: 4`): receives `count` interleaved `(x, y)` `f32` vertices (`count * 8 <= out_bytes`).
- `scratch` (`readwrite`, 1024 bytes, `align: 4`): explicit subdivision stack (`<= 24` frames × `36` bytes).
- Returns `count` (`2..4096`) on success, `-1` on invalid parameters, `-2` on output buffer capacity overflow.
