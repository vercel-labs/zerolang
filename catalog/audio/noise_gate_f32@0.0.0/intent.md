# audio/noise_gate_f32@0.0.0

Hysteresis noise gate with one-pole attack/release envelope detection, dual open/close thresholds (`open_thresh`, `close_thresh`), smoothed gain ramp to `1.0` or `floor_gain`, and in-place attenuation across `count` float32 samples, returning `count`.
