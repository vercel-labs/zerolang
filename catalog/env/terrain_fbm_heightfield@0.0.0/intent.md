# env/terrain_fbm_heightfield

Generates a deterministic `w × h` (`1 <= w, h <= 64`) multi-octave 2D value-noise fBm (fractional Brownian motion) terrain heightfield with Hermite smoothstep interpolation (`u^2 (3 - 2u)`), lacunarity `2.0`, and gain `0.5`.

## Behavior

- `params_in` (24 bytes): `[ox (f32), oy (f32), freq (f32 > 0), amp (f32), seed (u32), octaves (u32, 1..8)]`.
- `h_out` (`n_cells * 4` bytes): `f32` heightfield (`n_cells >= w * h`, `n_cells <= 4096`).
- `w`, `h` (`u32`, `1..64`), `n_cells` (`u32`, `w * h .. 4096`).
- Each octave hashes the 4 surrounding integer lattice corners with exact 32-bit mixing `((cx * 0x165667b1 + cy * 0x27d4eb2f + (seed + oct) * 0x55f7e771) ^ (>> 13)) * 0x4bf18311`, scales `(h >>> 8) * 2^-24` into `[0, 1)`, and bilinearly weights by smoothstep factors `(1 - u)` / `u`.
- Returns `0` on success, `1` on invalid dimensions/params (`freq <= 0`, `octaves` outside `1..8`, `w * h > n_cells`) or Wasm OOB.

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic with bit-exact 32-bit lattice hashing agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
