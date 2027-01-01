# shade/snell_refract_beer_f32@0.0.0

Evaluates dielectric Snell refraction with exact total internal reflection (TIR) fallback, Schlick Fresnel reflectance (`F = f0 + (1 - f0) * (1 - cos_i)^5`, `F = 1` on TIR), and RGB Beer–Lambert volumetric absorption (`tr_c = exp(-max(sig_c * max(path_len, 0), 0))`) using a 4th-order monotone rational exponential and zero external `rodata`.

- `in_ray`: readable 48-byte `[ix, iy, iz, nx, ny, nz, eta, path_len, sig_r, sig_g, sig_b, f0]`.
- `out_opt`: writable 32-byte `[tx, ty, tz, fresnel, tr_r, tr_g, tr_b, cos_t]`.
- Returns `0` on refraction, `1` on total internal reflection (`straight_line`, 0 stack bytes).
