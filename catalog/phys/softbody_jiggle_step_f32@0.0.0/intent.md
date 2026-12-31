# phys/softbody_jiggle_step_f32@0.0.0

Advances `n_pieces` soft-body jelly wobble pieces by one semi-implicit symplectic Euler step (`dt`), applying and zeroing per-piece slice/impact impulses, harmonic FEM restoring stiffness (`-k * q`), viscous damping (`-c * v`), vertical gravity `grav_y`, volume-preserving Poisson radial coupling (`a_squash += -vol_coupling * qy`), and symmetric amplitude clamping `[-max_amp, +max_amp]`.

- `pieces_state`: read-write `n_pieces * 64` bytes (16 `f32` per piece):
  - `[0..15]`: `q = [qx, qy, qz, q_squash]`
  - `[16..31]`: `v = [vx, vy, vz, v_squash]`
  - `[32..47]`: `imp = [ix, iy, iz, i_squash]` (applied via `v += imp * inv_mass`, then cleared to `0`)
  - `[48..63]`: `mat = [stiffness_k, damping_c, inv_mass, max_amp]`
- `n_pieces`: piece count (`0..4096`).
- `params`: readable 16-byte `[dt:f32, grav_y:f32, vol_coupling:f32, reserved:f32]`.
- Returns `n_pieces` on success, or `0` if `n_pieces == 0 || n_pieces > 4096`.
