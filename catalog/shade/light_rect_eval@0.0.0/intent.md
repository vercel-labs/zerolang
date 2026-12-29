# shade/light_rect_eval@0.0.0

Evaluates a one-sided rectangular area light via closest representative point and singularity-free form factor `ff = (ndotl * lndotl) * (area / (dist_sq + area))` from a 96-byte struct `params = [P(3), min_dist_sq, N(3), half_w, C(3), half_h, U(3), pad, V(3), pad, rgb(3), area]`, writing `[r, g, b, ff]` (`float32[4]`, 16 bytes) across x86-64, arm64, and wasm32.
