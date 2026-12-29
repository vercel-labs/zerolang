# audio-arm64/soft_clip_cubic_f32@0.0.0

In-place smooth `C^1` cubic soft-clipper over `count` `f32` audio samples: clamps each sample to `[-1.5, 1.5]` and evaluates `y = x - (4/27) * x^3`, mapping `[-1.5, 1.5]` smoothly onto `[-1.0, 1.0]` with unit slope at `0` and zero slope at `±1.5`.
