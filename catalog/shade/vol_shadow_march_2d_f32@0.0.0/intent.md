# shade/vol_shadow_march_2d_f32@0.0.0

Evaluates a jittered 2D volumetric Beer–Lambert shadow ray-march from query pixel `(px, py)` toward a point light `(lx, ly)` across a `w × h` `float32` optical density grid (`1 <= w, h <= 2048`), combining Wrenninge two-octave multiple scattering (`0.72 * exp(-tau) + 0.28 * exp(-0.28 * tau)`), Schneider Beer–Powder (`1.0 - 0.5 / (1.0 + 2.0 * rho0)`), and Hillaire analytical alpha-over (`bg * T + light * scat * powder * (1 - T)`), using zero external `rodata`.

- `density_grid`: readable `w * h * 4` bytes of `f32` optical density (`>= 0`).
- `ray_desc`: readable 56-byte `[px, py, lx, ly, lr, lg, lb, sigma_t, jitter, bg_r, bg_g, bg_b, n_steps:u32, step_len:f32]` (`n_steps` clamped to `[1, 32]`).
- `out_rgba`: writable 16-byte `[out_r, out_g, out_b, transmittance_T]`.
- Returns `steps_marched` (`1..32` on valid dims, `0` on `w == 0 || h == 0 || w > 2048 || h > 2048`).
