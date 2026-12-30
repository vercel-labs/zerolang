# geom/vcache_forsyth_score

Computes exact Tom Forsyth (2006) Linear-Speed Vertex Cache Optimization scores for a batch of `n_verts` vertices (`0 <= n_verts <= 1024`) using exact hardware `sqrt` (`s^1.5 = s * sqrt(s)`, `v^-0.5 = 1 / sqrt(v)`).

## Behavior

- `verts_in` (`n_verts * 8` bytes): `n_verts` records `[cache_pos (i32, -1 if not in LRU cache else 0..31), valence (u32, remaining unemitted triangles)]`.
- `scores_out` (`n_verts * 4` bytes): `f32` Forsyth vertex score per vertex.
- `n_verts` (`u32`, `0..1024`).
- For `valence == 0`: outputs `-1.0`.
- Otherwise:
  - `cache_score = 0.0` if `cache_pos < 0 || cache_pos >= 32`; `0.75` if `0 <= cache_pos < 3`; `(1 - (cache_pos - 3) / 29)^1.5` if `3 <= cache_pos < 32`.
  - `valence_score = 2.0 / sqrt(valence)`.
  - `score = cache_score + valence_score`.
- Returns `0` on success, `1` if `n_verts > 1024` or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
