# shade/dof_coc@0.0.0

Computes the thin-lens Depth-of-Field signed Circle of Confusion diameter `dst[0] = ((S2 - S1) / S2) * ((f * f) / ((S1 - f) * N))` and unsigned diameter `dst[1] = abs(dst[0])` from `params = [focal_len, aperture_N, focus_dist_S1, depth_S2]` (`float32[4]`, 16 bytes) across x86-64, arm64, and wasm32.
