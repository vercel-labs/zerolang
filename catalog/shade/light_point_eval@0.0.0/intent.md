# shade/light_point_eval@0.0.0

Evaluates a punctual point light with Frostbite/glTF smooth-windowed inverse-square attenuation from a 64-byte struct `params = [P(3), pad, N(3), min_dist_sq, Lp(3), inv_range_sq, rgb(3), intensity]`, writing `[r, g, b, atten]` (`float32[4]`, 16 bytes) across x86-64, arm64, and wasm32.
