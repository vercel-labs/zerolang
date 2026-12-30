# shade/brdf_disney_diffuse@0.0.0

Evaluates the Burley (2012) / Disney Principled retro-reflective diffuse BRDF `(albedo / pi) * F_L * F_V` where `FD90 = 0.5 + 2 * rough * ldoth^2`, writing `[r, g, b, scale]` (`float32[4]`, 16 bytes) from `params = [r, g, b, rough, ndotl, ndotv, ldoth, pad]` (32 bytes) with pinned IEEE-754 f32 agreement across x86-64, arm64, and wasm32.
