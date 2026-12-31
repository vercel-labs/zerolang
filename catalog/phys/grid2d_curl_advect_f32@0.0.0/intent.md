# phys/grid2d_curl_advect_f32@0.0.0

Advects a `w × h` `float32` scalar field (`1 <= w, h <= 2048`) by one timestep using an analytically divergence-free Bridson 2D curl stream-function velocity field (`vx = wind_x + curl_amp * s(u) * s'(v)`, `vy = buoyancy_y - curl_amp * s'(u) * s(v)` where `s(t) = 4*t*(1 - |t|)` and `s'(t) = 4*(1 - 2*|t|)` on wrapped `t ∈ [-1, 1]`, guaranteeing `∂vx/∂x + ∂vy/∂y ≡ 0`) coupled with exact 2nd-order single-pass BFECC/MacCormack anti-diffusion using interpolated centered second differences at `(x0, y0)..(x1, y1)`:
- `d2_x0 = (x0 > 0) ? (0.5*(src[x0-1,y0] + p10) - p00) : 0`, `d2_x1 = (x1+1 < w) ? (0.5*(p00 + src[x1+1,y0]) - p10) : 0`, `lap_x = (1 - tx)*d2_x0 + tx*d2_x1`.
- `d2_y0 = (y0 > 0) ? (0.5*(src[x0,y0-1] + p01) - p00) : 0`, `d2_y1 = (y1+1 < h) ? (0.5*(p00 + src[x0,y1+1]) - p01) : 0`, `lap_y = (1 - ty)*d2_y0 + ty*d2_y1`.
- `phi_mc = clamp(phi_hat - bfecc_gain * (tx*(1-tx)*lap_x + ty*(1-ty)*lap_y), phi_min, phi_max)`.
This correction vanishes identically on constant fields, on every linear ramp `a*x + b*y + c` at arbitrary fractional `(tx, ty)` (zero transport drift), and on every exact integer-cell translation (`tx = ty = 0`).

- `src_grid`: readable `w * h * 4` bytes of `f32` scalar density.
- `dst_grid`: writable `w * h * 4` bytes of `f32` (disjoint from `src_grid`).
- `params`: readable 32-byte `[dt, wind_x, buoyancy_y, curl_amp, curl_freq, decay, phase, bfecc_gain]`.
- Returns `w * h` cells advected (`0` if `w == 0 || h == 0 || w > 2048 || h > 2048`).
