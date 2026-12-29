# audio/reverb_allpass_f32@0.0.0

In-place Schroeder allpass reverb diffuser: for each sample, reads `d = ring[idx]`, outputs `d - x`, stores `x + d * g` into `ring[idx]`, advances circular index, and returns `count`.
