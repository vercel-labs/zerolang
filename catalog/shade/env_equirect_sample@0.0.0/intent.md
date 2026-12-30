# shade/env_equirect_sample@0.0.0

Bilinearly samples an RGBA `float32` equirectangular environment map (`env_bytes * 16` bytes) with horizontal azimuthal wraparound and vertical polar clamping, writing `[r, g, b, sin_theta]` (`float32[4]`, 16 bytes) where `sin_theta = sqrt(max(1 - dir_y^2, 0))` is the equirectangular solid-angle Jacobian.
