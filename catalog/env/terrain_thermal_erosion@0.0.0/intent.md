# env/terrain_thermal_erosion

Musgrave (1989) symmetric thermal talus-angle erosion pass on a `w × h` heightfield (`3 <= w, h <= 64`).

## Behavior

- `h_in` (`n_cells * 4` bytes): input `w × h` `f32` heightfield (`n_cells >= w * h`, `n_cells <= 4096`).
- `h_out` (`n_cells * 4` bytes): output eroded `f32` heightfield.
- `params_in` (8 bytes): `[talus (f32, >= 0), rate (f32, in [0, 1])]`.
- `w`, `h` (`u32`, `3..64`), `n_cells` (`u32`, `w * h .. 4096`).
- Border cells are copied unchanged. Each interior cell `(x, y)` sums signed talus excess over its 4 cardinal neighbors `(x±1, y), (x, y±1)` and updates `h_out(x, y) = h_in(x, y) + 0.25 * rate * delta`, conserving mass symmetrically across every interior edge.
- Returns `0` on success, `1` on invalid dimensions/params or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
