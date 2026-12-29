# audio/pan_stereo_law_f32@0.0.0

Pans `count` mono float32 samples into interleaved stereo `(L, R)` pairs under `law = 0` (linear), `1` (constant-power -3 dB `sqrt(1-p), sqrt(p)`), or `2` (-4.5 dB compromise `(1-p)^(3/4), p^(3/4)`), returning `count`.
