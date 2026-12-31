# phys/grid2d_curl_advect_f32@0.0.0

Advects a `w × h` `float32` scalar field (`1 <= w, h <= 2048`) by one timestep using an analytically divergence-free Bridson 2D curl stream-function velocity field (`vx = wind_x + curl_amp * s(u) * s'(v)`, `vy = buoyancy_y - curl_amp * s'(u) * s(v)` where `s(t) = 4*t*(1 - |t|)` and `s'(t) = 4*(1 - 2*|t|)` on wrapped `t ∈ [-1, 1]`, guaranteeing `∂vx/∂x + ∂vy/∂y ≡ 0`) coupled with sharpness-preserving 2nd-order MacCormack/BFECC back-and-forward error correction clamped to the 2×2 source neighborhood `[phi_min, phi_max]` (preventing semi-Lagrangian blob melting and overshoot ringing without an extra scratch grid).

- `src_grid`: readable `w * h * 4` bytes of `f32` scalar density.
- `dst_grid`: writable `w * h * 4` bytes of `f32` (disjoint from `src_grid`).
- `params`: readable 32-byte `[dt, wind_x, buoyancy_y, curl_amp, curl_freq, decay, phase, bfecc_gain]`.
- Returns `w * h` cells advected (`0` if `w == 0 || h == 0 || w > 2048 || h > 2048`).
