# geom/remesh_edge_classify

Botsch-Kobbelt isotropic remeshing edge classifier: classifies each edge against target length `L` into `0 = keep`, `1 = split` (`len > 4/3 * L`), or `2 = collapse` (`len < 4/5 * L`).

## Behavior

- `edges_in` (`n_edges * 24` bytes): `n_edges` endpoint pairs `[ax, ay, az, bx, by, bz]` (`f32`).
- `target_in` (4 bytes): `[L]` (`f32`, target edge length, must be `> 0.0`).
- `flags_out` (`n_edges * 4` bytes): `u32` action per edge (`0 = keep`, `1 = split`, `2 = collapse`).
- `n_edges` (`u32`, `0..1024`).
- Returns `0` on success, `1` if `L <= 0.0`, `n_edges > 1024`, or Wasm OOB/overlap.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` squared-length comparisons agree across `x86_64`, `arm64`, and `wasm32`.
