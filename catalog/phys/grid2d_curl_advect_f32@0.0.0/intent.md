# phys/grid2d_curl_advect_f32@0.0.0

Advects a `w × h` `float32` scalar field (`1 <= w, h <= 2048`) by one timestep using an analytically divergence-free Bridson 2D curl stream-function velocity field (`vx = wind_x + curl_amp * s(u) * s'(v)`, `vy = buoyancy_y - curl_amp * s'(u) * s(v)` where `s(t) = 4*t*(1 - |t|)` and `s'(t) = 4*(1 - 2*|t|)` on wrapped `t ∈ [-1, 1]`, guaranteeing `∂vx/∂x + ∂vy/∂y ≡ 0`) coupled with single-pass sub-cell BFECC/MacCormack anti-diffusion (`err = -(tx*(1-tx)*lap_x + ty*(1-ty)*lap_y)` where `lap_x = 0.5*(src[x0m,y0] + src[x1p,y0]) - phi_hat` and `lap_y = 0.5*(src[x0,y0m] + src[x0,y1p]) - phi_hat`), clamped to the 2×2 source neighborhood `[phi_min, phi_max]`. The `tx*(1-tx)` / `ty*(1-ty)` factors vanish identically on exact integer-cell translations (`tx = ty = 0`) and apply exact 2nd-order anti-diffusion on fractional shifts without an extra scratch grid.

- `src_grid`: readable `w * h * 4` bytes of `f32` scalar density.
- `dst_grid`: writable `w * h * 4` bytes of `f32` (disjoint from `src_grid`).
- `params`: readable 32-byte `[dt, wind_x, buoyancy_y, curl_amp, curl_freq, decay, phase, bfecc_gain]`.
- Returns `w * h` cells advected (`0` if `w == 0 || h == 0 || w > 2048 || h > 2048`).
