# geom/orient3d_certified@0.0.0

Certified exact 3D orientation predicate `sign(det([a - d, b - d, c - d]))` for four 3D integer points in `[-2^61, +2^61]` (`i64`), evaluated via exact 256-bit two's-complement multi-precision arithmetic (6 exact 192-bit triple products accumulated into an 8×`u32` signed 256-bit accumulator). Eliminates all floating-point catastrophic cancellation (including `t = 2^60` near-degenerate stress configurations).

## Signature
`(pts: ptr<u8>, work: ptr<u8>) -> i64`
- `pts` (`read`, `align: 8`, `96` bytes): `12 × i64` coordinates `[a.x, a.y, a.z, b.x, b.y, b.z, c.x, c.y, c.z, d.x, d.y, d.z]`, each in `[-2^61, +2^61]`.
- `work` (`readwrite`, `align: 8`, `128` bytes): `[0..71]` shifted 3×3 matrix `M = [a-d; b-d; c-d]` (`9 × i64`), `[72..103]` 256-bit signed accumulator (`8 × u32`), `[104..127]` 192-bit product scratch (`6 × u32`).
- Returns `0` if coplanar (`det == 0`), `1` if positive (`det > 0`), `2` if negative (`det < 0`), or `-1` if any coordinate is outside `[-2^61, +2^61]`.
