# audio/granular_grain_add_f32@0.0.0

Granular synthesis grain mixer: resamples `grain_src` at fractional pitch `rate` with linear interpolation, shapes by parabolic bell window `4*p*(1-p)*gain`, accumulates into `dst`, clears `active` when grain completes, and returns samples processed.
