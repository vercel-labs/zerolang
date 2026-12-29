# audio/doppler_delay_shift_f32@0.0.0

Continuous fractional-delay Doppler pitch-shift line: writes each float32 sample to `ring`, linearly interpolates at ramped delay `delay += delta_delay` clamped to `[min_delay, min(max_delay, ring_len-1)]`, and returns `count`.
