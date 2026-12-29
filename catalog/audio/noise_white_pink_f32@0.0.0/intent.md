# audio/noise_white_pink_f32@0.0.0

Deterministic xorshift32 white noise (`mode=0`) and Paul Kellet 3-pole 1/f pink noise (`mode=1`) generator scaled by `gain`, reseeding zero state to `0x9e3779b9`, writing `count` float32 samples into `dst`, and returning `count`.
