# chroma_downsample_420@0.0.0

Downsample one pair of 4:4:4 chroma rows (`row0[0..2*out_samples)` and `row1[0..2*out_samples)`) to one 4:2:0 chroma row `dst[0..out_samples)` (`out_samples` in `0..1024`) using exact 2x2 rounded box averaging: `dst[i] = (row0[2*i] + row0[2*i+1] + row1[2*i] + row1[2*i+1] + 2) >> 2`. Disjoint `dst` from `row0` and `row1`. Returns `0`.
