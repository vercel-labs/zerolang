# audio/synth_jelly_wobble_f32@0.0.0

Synthesizes and additively mixes `n_samples` (`1..4096`) of a Jelly soft-body wobble formant boing voice into mono `float32` PCM (`out_pcm`), combining a parabolic-sine LFO frequency modulator (`inst_f = max(freq_norm * (1 + fm_depth * psin(lfo_phase)), 0.0005)`) driving a fundamental + 2nd-harmonic parabolic-sine oscillator (`0.75 * psin(phase) + 0.25 * psin(2 * phase)`) with exponential envelope decay and zero external `rodata`.

- `state_inout`: `readwrite` 32-byte `[phase, lfo_phase, freq_norm, lfo_rate, fm_depth, env, env_decay, gain]`.
- `out_pcm`: `readwrite` `n_samples * 4` bytes of mono `f32` PCM (additive mix).
- Returns `n_samples` synthesized (`0` if `n_samples == 0 || n_samples > 4096`).
