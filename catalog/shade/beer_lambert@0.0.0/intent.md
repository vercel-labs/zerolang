# shade/beer_lambert@0.0.0

Evaluates branchless monotonic per-channel Beer-Lambert spectral transmittance `1 / (1 + x + 0.48·x² + 0.235·x³)` where `x = max(sigma_rgb * max(dist, 0), 0)`, returning `(trans_r, trans_g, trans_b, 0)` in `xmm0`.
