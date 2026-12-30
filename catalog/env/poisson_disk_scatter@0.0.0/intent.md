# env/poisson_disk_scatter

Deterministic 2D Poisson-disk foliage and prop scatterer using xorshift32 candidate dart generation (`state = seed | 1`) and exact squared minimum-distance (`r_min^2`) rejection against all previously placed points.

## Behavior

- `params_in` (16 bytes): `[domain_w (f32 > 0), domain_h (f32 > 0), r_min (f32 > 0), seed (u32)]`.
- `pts_out` (`max_pts * 8` bytes, `readwrite`): placed `[x, y]` (`f32`) points in `[0, domain_w) × [0, domain_h)`.
- `max_pts` (`u32`, `1..64`), `n_cands` (`u32`, `1..512`).
- Each dart advances xorshift32 (`s ^= s<<13; s ^= s>>>17; s ^= s<<5`) twice, maps `(s >>> 8) * 2^-24` into `[0, domain_w) × [0, domain_h)`, rejects if any existing point has `dist^2 < r_min^2`, and appends otherwise until `n_placed == max_pts` or `n_cands` darts have been tested.
- Returns `n_placed` (`0..max_pts`; returns `0` if any parameter is out of range or Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic with bit-exact xorshift32 state agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
