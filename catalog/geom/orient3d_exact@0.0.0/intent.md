# geom/orient3d_exact

Robust 3D orientation predicate for four `f32` points `a, b, c, d`, evaluated in promoted IEEE-754 `f64` precision.

## Behavior

Reads 12 `f32` values `[ax,ay,az, bx,by,bz, cx,cy,cz, dx,dy,dz]` (48 bytes, 4-byte aligned) from `pts_in` and returns `sign`:
- `0`: coplanar (`det == 0.0`)
- `1`: positive orientation (`det > 0.0`, i.e., `d` below CCW triangle `a,b,c`)
- `2`: negative orientation (`det < 0.0`)
- `3`: out-of-bounds pointer (Wasm32)

where `u = a - d`, `v = b - d`, `w = c - d` in `f64`, and `det = ux*(vy*wz - vz*wy) - uy*(vx*wz - vz*wx) + uz*(vx*wy - vy*wx)`.

## Determinism tier

Tier 1 (cross-ISA bit-exact): promoted IEEE-754 `f64` arithmetic without FMA yields bit-identical orientation signs across `x86_64`, `arm64`, and `wasm32`.
