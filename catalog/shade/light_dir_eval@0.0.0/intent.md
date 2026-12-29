# shade/light_dir_eval@0.0.0

Evaluates directional light incident radiance `dst[0..2] = rgb * ((max(dot(N, L), 0) * vis) * intensity)` and `dst[3] = max(dot(N, L), 0)` from a 48-byte packed struct `params = [N(3), pad, L(3), vis, rgb(3), intensity]` across x86-64, arm64, and wasm32.
