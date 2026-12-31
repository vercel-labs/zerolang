# phys/softbody_deform_eval_f32@0.0.0

Evaluates the inverse volume-preserving soft-body jiggle deformation at local query point `p_in = [px, py, pz, half_h]` using piece state `piece_state[0..15] = [qx, qy, qz, q_squash]` (compatible with `phys/softbody_jiggle_step_f32@0.0.0`), writing rest-space SDF coordinates and a conservative shear-aware Lipschitz distance multiplier `[rx, ry, rz, lip_scale]` to `out_deformed`.

- `hh = max(half_h, 0.001)`, `h_norm = clamp(py / hh + 1.0, 0.0, 2.0) * 0.5` (planted base at `y = -half_h`, full lateral wobble at top `y = +half_h`).
- `sy = clamp(1.0 + qy, 0.5, 2.0)`, `sr = clamp(1.0 / sqrt(sy) + 0.5 * q_squash, 0.5, 2.0)`.
- `rx = (px - qx * h_norm) / sr`, `ry = py / sy`, `rz = (pz - qz * h_norm) / sr`.
- `lip_scale = min(sy, sr) / (1.0 + sqrt(qx^2 + qz^2) / (2.0 * hh))` (strictly `<= 1 / ||J_F||_2`, preventing sphere-trace overstep under arbitrary lateral shear).
- Returns `0` (`straight_line`, 0 stack bytes).
