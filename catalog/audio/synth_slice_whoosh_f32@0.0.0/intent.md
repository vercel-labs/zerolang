# audio/synth_slice_whoosh_f32@0.0.0

Synthesizes and additively mixes `n_samples` (`1..4096`) of a Jelly knife blade slice whoosh voice into mono `float32` PCM (`out_pcm`), combining a state-variable bandpass-filtered Xorshift32 white-noise air sweep (with downward cutoff decay `0.999` per sample) and a metallic parabolic-sine blade shing ring (`0.25×` amplitude at normalized frequency `0.14`), updating persistent 32-byte `state_inout` in place with zero external `rodata`.

- `state_inout`: `readwrite` 32-byte `[rng_state:u32, lp_z:f32, bp_z:f32, env:f32, env_decay:f32, cutoff_norm:f32, ring_phase:f32, gain:f32]`.
- `out_pcm`: `readwrite` `n_samples * 4` bytes of mono `f32` PCM (additive mix).
- Returns `n_samples` synthesized (`0` if `n_samples == 0 || n_samples > 4096`).
