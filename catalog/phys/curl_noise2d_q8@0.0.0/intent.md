# phys/curl_noise2d_q8@0.0.0

Evaluates a 2D divergence-free integer curl-noise velocity field sample from a deterministic scalar stream-function potential `psi(gx, gy) = ((h ^ (h >> 7)) + (h >> 3)) & 255` with `h = gx * 31 + gy * 127 + seed` on quantized grid coordinates `gx = x >> scale_shift`, `gy = y >> scale_shift`. Returns packed `(vx & 0xffff) | ((vy & 0xffff) << 16)` where `vx = psi(gx, gy + 1) - psi(gx, gy - 1)` and `vy = psi(gx - 1, gy) - psi(gx + 1, gy)` (finite-difference curl of the scalar potential, suitable for volumetric smoke and fluid advection).
