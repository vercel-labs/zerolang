# audio/synth_impact_thud_f32@0.0.0

Synthesizes and additively mixes `n_samples` (`1..4096`) of a Jelly tabletop impact / drop thud voice into mono `float32` PCM (`out_pcm`), combining an exponentially pitch-dropping sub-bass parabolic-sine body (`freq_norm = max(freq_norm * pitch_decay, 0.001)`) and a fast-decaying Xorshift32 noise transient click (`0.4 * wn * click_env`, `click_env *= 0.92`), persisting the 32-byte `state_inout` in place with zero external `rodata`.

- `state_inout`: `readwrite` 32-byte `[phase:f32, freq_norm:f32, pitch_decay:f32, body_env:f32, body_decay:f32, click_env:f32, rng_state:u32, gain:f32]`.
- `out_pcm`: `readwrite` `n_samples * 4` bytes of mono `f32` PCM (additive mix).
- Returns `n_samples` synthesized (`0` if `n_samples == 0 || n_samples > 4096`).
