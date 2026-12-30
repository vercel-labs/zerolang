# color/gamut_map_f32

Luminance-preserving gamut mapping of `npixels` (`0..512`) linear RGB `f32` pixels into `[0, 1]³` using luma weights `luma_w[3]`: desaturates out-of-gamut colors along the constant-luminance ray toward `(Y, Y, Y)` while leaving in-gamut pixels exact.
