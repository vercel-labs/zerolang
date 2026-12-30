# phys/curl_noise2d_q8@0.0.0

Evaluates a 2D divergence-free integer curl-noise velocity field sample from a
deterministic Perlin/value lattice potential `P(gx, gy, seed)` for volumetric
smoke and fluid advection.

Given grid coordinates `(x, y)`, `scale_shift` (`0..8`), and `seed` (`u32`):
- Computes lattice cell `gx = x >> scale_shift`, `gy = y >> scale_shift`
- Evaluates deterministic Mersenne-stride lattice potential `P(a, b, s)` in `0..255`:
  `h = (a * 31 + b * 127 + s) mod 2^32`,
  `P = ((h ^ (h >> 7) ^ (h >> 13)) + (h >> 3)) & 255`
- Computes exact central-difference curl:
  `vx = P(gx, gy + 1, seed) - P(gx, gy - 1, seed)` (signed Q8 velocity in `-255..+255`)
  `vy = P(gx - 1, gy, seed) - P(gx + 1, gy, seed)` (signed Q8 velocity in `-255..+255`)
- Returns `(vx & 0xffff) | ((vy & 0xffff) << 16)`.

## Contract

- Inputs: `x, y, seed` (`u32`), `scale_shift` (`u32`, `0..8`)
- Return: `packed_vel` (`u32`)
- Pure, branchless leaf routine: zero memory accesses, zero stack usage.
