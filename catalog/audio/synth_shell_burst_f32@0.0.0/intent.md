# audio/synth_shell_burst_f32@0.0.0

Synthesizes and additively mixes `n_samples` (`1..4096`) of a Fireworks aerial shell detonation boom voice into mono `float32` PCM (`out_pcm`), combining a 2-pole cascaded low-pass filtered Xorshift32 noise blast roar (`lp1 += cutoff*(wn - lp1); lp2 += cutoff*(lp1 - lp2)`) with a deep sub-bass parabolic-sine shockwave (`0.5 * psin(sub_phase)`, `sub_phase += 0.0025`) passed through soft saturation (`x / (1 + |x|)`) and exponential decay, persisting the 32-byte `state_inout` in place with zero external `rodata`.

- `state_inout`: `readwrite` 32-byte `[rng_state:u32, lp1:f32, lp2:f32, sub_phase:f32, env:f32, env_decay:f32, cutoff:f32, gain:f32]`.
- `out_pcm`: `readwrite` `n_samples * 4` bytes of mono `f32` PCM (additive mix).
- Returns `n_samples` synthesized (`0` if `n_samples == 0 || n_samples > 4096`).
