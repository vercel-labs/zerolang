# audio/pvoc_phase_advance_f32@0.0.0

Phase vocoder STFT bin phase unwrapping and synthesis phase accumulator for time-stretching and pitch-shifting: wraps phase deviation `(cur - prev - k*omega_hop)` into `[-pi, pi]`, advances `synth_phase[k] += true_inc * stretch_ratio`, updates `prev_phase[k] = cur_phase[k]`, and returns `bins`.
