# geom/sdf_torus

Signed distance from a 3D point `p` to a torus centered at the origin in the XZ plane with major radius `R` and minor radius `r`.

## Behavior

Reads 5 packed IEEE-754 `f32` values `[px, py, pz, major_r, minor_r]` (20 bytes, 4-byte aligned) from `params_in`, writes 1 `f32` (`signed_dist`, 4 bytes) to `out`, and returns `status = 0` (`1` on out-of-bounds Wasm pointer):
- `qx = sqrt(px*px + pz*pz) - major_r`
- `signed_dist = sqrt(qx*qx + py*py) - minor_r`

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-6` across `x86_64`, `arm64`, and `wasm32`.
