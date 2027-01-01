# shade/caustic_clearcoat_f32@0.0.0

Evaluates dual-lobe wet dielectric GGX clearcoat specular (`F0 = 0.04`, Schlick Fresnel, GGX NDF with roughness clamped to `[0.02, 1.0]`, energy-bounded microfacet denominator) combined with focused RGB transmissive caustic floor projection through a translucent jelly volume (`focus * ndotl^2 / (1 + 0.6 * max(jelly_thick, 0))`), using zero external `rodata`.

- `desc`: readable 64-byte `[nx, ny, nz, vx, vy, vz, lx, ly, lz, coat_rough, coat_weight, caust_r, caust_g, caust_b, caust_focus, jelly_thick]`.
- `out_rgb`: writable 16-byte `[out_r, out_g, out_b, coat_spec]`.
- Returns `0` (`straight_line`, 0 stack bytes).
