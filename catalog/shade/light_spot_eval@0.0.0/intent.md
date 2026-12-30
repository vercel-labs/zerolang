# shade/light_spot_eval@0.0.0

Evaluates a punctual spot light with Frostbite/glTF smooth-windowed inverse-square attenuation and angular cone falloff from an 80-byte struct `params = [P(3), min_dist_sq, N(3), inv_range_sq, Lp(3), spot_scale, D(3), spot_offset, rgb(3), intensity]`, writing `[r, g, b, atten]` (`float32[4]`, 16 bytes) across x86-64, arm64, and wasm32.
