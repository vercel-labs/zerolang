# shade/brdf_ggx_sample@0.0.0

Importance-samples an isotropic GGX microfacet bounce direction using the Dupuy-Benyoub spherical-cap VNDF method. Updates `ray_inout` with the offset origin, reflected direction, and inverse direction, multiplies `throughput_inout` by the exact energy-conserving weight `F * G2 / G1(V)`, and returns the VNDF PDF in `xmm0`.
