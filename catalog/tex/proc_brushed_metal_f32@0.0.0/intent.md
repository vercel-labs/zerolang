# tex/proc_brushed_metal_f32@0.0.0

Evaluates a 2D anisotropic brushed stainless-steel metal blade material by combining a primary longitudinal directional Hermite value-noise streak at `(u * brush_freq_u, v * brush_freq_v)` (weight `0.7`) and a secondary fine micro-scratch streak at `(u * brush_freq_u * 0.5, v * brush_freq_v * 3.0)` (weight `0.3`), outputting modulated metallic RGB albedo and anisotropic roughness (`clamp(base_rough + 0.15 * contrast * |groove|, 0.02, 1.0)`), with zero external `rodata`.

- `query`: readable 40-byte `[u, v, brush_freq_u, brush_freq_v, contrast, base_r, base_g, base_b, base_rough, seed:u32]`.
- `out_mat`: writable 16-byte `[albedo_r, albedo_g, albedo_b, rough_aniso]`.
- Returns `0` (`bounded_loop`, 2 passes, 0 stack bytes on `arm64`).
