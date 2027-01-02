# img-wasm/bloom_thresh_vec4@0.0.0

Applies a soft-knee quadratic HDR bright-pass threshold to one linear `f32x4` RGBX pixel at `src` using `v128` SIMD and writes `(r, g, b, 0)` to `dst`. Returns `0` on success or `1` untouched when `src >u 65520` or `dst >u 65520`.
