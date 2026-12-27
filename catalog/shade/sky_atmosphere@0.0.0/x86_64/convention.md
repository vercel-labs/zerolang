# shade/sky_atmosphere@0.0.0 — x86_64 convention

- Entry: `xmm0 = unit ray_dir`, `xmm1 = unit sun_dir`, `xmm2 = (dist_m, cam_alt_m, fog_density, sun_strength)`.
- Return: `xmm0 = (r, g, b, transmittance)` (`transmittance = 0` for infinite sky dome, `(0, 1]` for finite aerial perspective).
- Profile: `zerolang-simd-v1`, 0 stack bytes, 0 rodata.
