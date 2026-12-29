# audio/window_hann_f32@0.0.0

Applies a periodic Hann STFT analysis/synthesis window `dst[i] = src[i] * 0.5 * (1 - cos(i*step))` using a coupled-form complex phasor recurrence from `params = {cos_step, sin_step}`, returning `count`.
