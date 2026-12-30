# geom/mesh_inset_face

Insets a `k`-gon polygonal face (`3 <= k <= 64`) toward its centroid by factor `inset_t` and optional normal offset `depth`, emitting `2*k` vertices (`k` outer + `k` inset) and `3*k - 2` CCW triangles (`2*k` border quad triangles + `k - 2` inner cap fan triangles).

## Behavior

- `ring_in` (`k * 12` bytes): `k` CCW face vertices (`f32[3]`).
- `params_in` (8 bytes): `[inset_t, depth]` (`f32`).
- `verts_out` (`k * 24` bytes): `k` outer vertices followed by `k` inset vertices `p_i + inset_t*(centroid - p_i) + depth*unit_normal`.
- `indices_out` (`k * 36` bytes capacity; `(3*k - 2) * 12` bytes written): `2*k` border quad triangles + `k - 2` inner cap fan triangles.
- `k` (`u32`, `3..64`): face vertex count. Returns `0` on success, `1` if `k < 3 || k > 64` (or Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
