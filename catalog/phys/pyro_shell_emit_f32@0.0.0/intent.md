# phys/pyro_shell_emit_f32@0.0.0

Emits `n_stars` (`1..512`) deterministic 3D firework burst star particles into `out_particles` (`n_stars * 32` bytes of `[px, py, pz, vx, vy, vz, life, temp_norm]`), supporting 3 shell morphologies (`0` = Fibonacci-sphere Chrysanthemum/Peony, `1` = equatorial Saturn Ring, `2` = double-shell outer + `0.55×` inner pistil) with exact unit-circle normalized golden-angle azimuths, deterministic speed/lifetime variance, and zero external `rodata`.

- `desc`: readable 48-byte `[ox, oy, oz, speed_min, speed_max, jitter_amp, base_r, base_g, base_b, life_sec, seed:u32, shell_type:u32]`.
- `out_particles`: writable `n_stars * 32` bytes (`8 × f32` per star).
- Returns `n_stars` emitted (`0` if `n_stars == 0 || n_stars > 512`).
