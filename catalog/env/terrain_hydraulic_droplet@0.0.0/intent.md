# env/terrain_hydraulic_droplet

Particle-based hydraulic erosion droplet tracer (Beyer 2015) on a `w × h` (`3 <= w, h <= 64`) heightfield with bilinear height/gradient sampling, inertial flow stepping, sediment capacity, and 4-corner bilinear erosion/deposition.

## Behavior

- `h_buf` (`n_cells * 4` bytes, `readwrite`): `w × h` `f32` heightfield (`n_cells >= w * h`, `n_cells <= 4096`).
- `drop_in` (32 bytes): `[px, py, inertia, capacity_k, erode_rate, deposit_rate, evap_rate, min_slope]` (`f32`).
- `w`, `h` (`u32`, `3..64`), `n_cells` (`u32`, `w * h .. 4096`), `max_steps` (`u32`, `1..64`).
- Traces a droplet (`dx = 0, dy = 0, speed = 1.0, water = 1.0, sed = 0.0`) for up to `max_steps` steps, stopping early if the droplet leaves `[0, w - 1) × [0, h - 1)` or gradient/direction magnitude drops to `<= 1e-6`.
- Returns `steps_taken` (`0..max_steps`; `0` on invalid parameters or Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
