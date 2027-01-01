# audio/synth_crackle_burst_f32@0.0.0

Synthesizes and additively mixes `n_samples` (`1..4096`) of a Fireworks chrysanthemum / dragon-egg pop-crackle voice into mono `float32` PCM (`out_pcm`), generating sparse Poisson-triggered pop impulses (`u < density_prob -> pop_env = 1.0`, `pop_env *= 0.82`) modulated by Xorshift32 noise and shaped by a 1-pole high-pass snap filter (`hp_out = 0.85 * (hp_out + raw - hp_prev)`) under an exponentially decaying bed envelope, persisting the 32-byte `state_inout` in place with zero external `rodata`.

- `state_inout`: `readwrite` 32-byte `[rng_state:u32, pop_env:f32, hp_prev:f32, hp_out:f32, density_prob:f32, bed_env:f32, bed_decay:f32, gain:f32]`.
- `out_pcm`: `readwrite` `n_samples * 4` bytes of mono `f32` PCM (additive mix).
- Returns `n_samples` synthesized (`0` if `n_samples == 0 || n_samples > 4096`).
