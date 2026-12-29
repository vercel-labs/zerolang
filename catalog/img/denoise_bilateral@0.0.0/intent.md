# img/denoise_bilateral@0.0.0

Evaluates a 3x3 edge-preserving bilateral filter over a 9-pixel RGBA `float32` neighborhood `patch` (144 bytes, center at index 4) with spatial weights and inverse range variance `cfg = [w_center, w_edge, w_corner, inv_sigma_r_sq]` (16 bytes), using `w = w_spatial / (1 + ||p - c||^2 * inv_sigma_r_sq)`, preserving center alpha, with 0-ULP pinned IEEE-754 f32 agreement across x86-64, arm64, and wasm32.
