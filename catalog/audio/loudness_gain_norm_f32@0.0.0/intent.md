# audio/loudness_gain_norm_f32@0.0.0

LUFS/RMS loudness normalizer: computes clamped target gain `clamp(sqrt(target_energy / cur_energy), min_gain, max_gain)`, smoothly ramps `cur_gain` per sample via `smooth_a`, clamps output to `[-ceiling, ceiling]`, and returns `count`.
