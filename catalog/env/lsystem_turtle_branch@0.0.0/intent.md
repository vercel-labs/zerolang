# env/lsystem_turtle_branch

3D L-system tree branch turtle interpreter supporting forward segment emission (`F`), 3D yaw (`+`/`-`) and pitch (`&`/`^`) orthonormal frame rotations, and 4-deep branch state push/pop (`[`/`]`).

## Behavior

- `rules_in` (`len` bytes): ASCII L-system string (`F`, `+`, `-`, `&`, `^`, `[`, `]`; unknown symbols ignored).
- `params_in` (20 bytes): `[step_len (f32 > 0), base_radius (f32 > 0), radius_decay (f32 in (0, 1]), cos_a (f32), sin_a (f32)]`.
- `segs_out` (`max_segs * 32` bytes): emitted tapered 3D branch segments `[x0, y0, z0, r0, x1, y1, z1, r1]` (`f32[8]`).
- `stack_buf` (256 bytes, `readwrite`): caller-provided scratch buffer for up to 4 nested `[` / `]` turtle states (`13 f32` = 52 bytes per slot, stride 64 bytes).
- `len` (`u32`, `0..256`), `max_segs` (`u32`, `0..64`).
- Starts at `pos = (0, 0, 0)`, `head = (0, 1, 0)`, `left = (1, 0, 0)`, `up = (0, 0, 1)`, `r = base_radius`.
- Returns `n_segs` (`0..max_segs`; `0` on invalid params or Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic with precomputed `(cos_a, sin_a)` agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
