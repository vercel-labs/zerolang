# shade/brdf_ggx_eval@0.0.0

Evaluates a multi-lobe physically based BRDF combining anisotropic height-correlated Smith-GGX specular, energy-conserving Lambert diffuse, Charlie grazing sheen, and isotropic GGX dielectric clearcoat, returning `brdf * dot(N, L)` in `xmm0` and the mixed VNDF/cosine sampling PDF in `xmm1`.
