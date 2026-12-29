# audio/deesser_split_f32@0.0.0

Split-band vocal de-esser: splits each float32 sample via a first-order high-pass filter into low and sibilant high bands, tracks high-band peak envelope with attack/release, and attenuates only the sibilant band above threshold down to `min_gain`, returning `count`.
