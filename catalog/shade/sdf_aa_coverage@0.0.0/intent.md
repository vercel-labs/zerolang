# shade/sdf_aa_coverage@0.0.0

Computes analytic pixel-derivative SDF anti-aliased coverage (`clamp(0.5 - d / max(aa_w, 1e-6), 0, 1)`) and cubic Hermite smoothstep coverage, returning `(linear_cov, smooth_cov, 0, 0)` in `xmm0`.
