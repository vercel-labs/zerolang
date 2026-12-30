# color/wheels_lgg_f32

Apply 3-way color wheels Lift / Gamma / Gain (`params = [lift_rgb, inv_gamma_rgb, gain_rgb]`, 9 × `f32`) to `npixels` (`0..512`) RGB `f32` pixels: `v = clamp(gain * (x + lift*(1-x)), 0, 1)`, then `v^(inv_gamma)` via branchless IEEE-754 `log2`/`exp2`.
