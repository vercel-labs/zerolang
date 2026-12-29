# audio/spectral_noise_gate_f32@0.0.0

Frequency-domain STFT spectral noise gate: attenuates interleaved complex `(re, im)` float32 bins whose power `re^2 + im^2` falls below `noise_floor[k] * thresh_mult` using soft knee gain clamped to `[floor_gain, 1.0]`, returning `bins`.
