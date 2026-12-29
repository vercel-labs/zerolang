# audio/reverb_comb_lp_f32@0.0.0

Lowpass-damped Schroeder/Freeverb feedback comb filter: accumulates delayed ring output into `dst`, updates one-pole damping filter `lp = lp*damp1 + out*damp2`, writes `src[i] + lp*feedback` back into `ring`, and returns `count`.
