# audio/biquad_filter_mono_f32@0.0.0

Applies an in-place Transposed Direct-Form II mono biquad filter across `count` float32 samples using `coeffs = {b0, b1, b2, a1, a2}` and updating `state = {z1, z2}`, returning `count`.
