# geom/mesh_extrude_face

Extrudes a `k`-gon polygonal face ring (`3 <= k <= 64`) along displacement vector `(dx, dy, dz)`, emitting `2*k` vertices (`k` base + `k` cap) and `3*k - 2` CCW triangles (`2*k` side-wall triangles + `k - 2` cap fan triangles).

## Behavior

- `ring_in` (`k * 12` bytes): `k` base ring vertex positions (`f32[3]`).
- `disp_in` (12 bytes): `[dx, dy, dz]` (`f32`).
- `verts_out` (`k * 24` bytes): `k` base vertices followed by `k` displaced cap vertices.
- `indices_out` (`k * 36` bytes capacity; `(3*k - 2) * 12` bytes written): `2*k` side-quad triangles `(i, ni, k+ni), (i, k+ni, k+i)` followed by `k - 2` cap fan triangles `(k, k+j, k+j+1)`.
- `k` (`u32`, `3..64`): face vertex count. Returns `0` on success, `1` if `k < 3 || k > 64` (or Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` additions and exact integer indices agree within `1e-6` across `x86_64`, `arm64`, and `wasm32`.
