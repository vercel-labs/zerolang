# audio/synth_additive_voice_f32@0.0.0

4-partial additive synthesis voice: sums 4 independent wrapped-phase `C^1` parabolic sine oscillators (`4*t*(1-|t|) * amp_k`) with per-partial phase increments `inc0..3` and amplitudes `amp0..3` into `dst`, advancing `state[0..3]` and returning `count`.
