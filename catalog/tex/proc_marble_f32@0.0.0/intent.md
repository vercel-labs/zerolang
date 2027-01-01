# tex/proc_marble_f32@0.0.0

Evaluates a 2D procedural veined marble tabletop material using a 3-octave Hermite value-noise fBm (lacunarity `2.0`, gain `0.5`) domain-warping a periodic calcite vein wave (`vein = (1 - smoothstep(0, 1, 2*|wrap(px*scale*vein_freq + warp_amp*fbm)|))^4`), blending base stone and vein RGB albedos and polished-stone roughness (`0.08 + 0.14 * vein`), with zero external `rodata`.

- `query`: readable 48-byte `[px, py, scale, vein_freq, warp_amp, base_r, base_g, base_b, vein_r, vein_g, vein_b, seed:u32]`.
- `out_mat`: writable 16-byte `[albedo_r, albedo_g, albedo_b, roughness]`.
- Returns `0` (`bounded_loop`, 3 octaves, 0 stack bytes on `arm64`).
