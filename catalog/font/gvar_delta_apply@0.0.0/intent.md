# font/gvar_delta_apply

Apply an OpenType `gvar` region scalar `scalar_q14` (`F2DOT14` in `[-16384, +16384]`)
to `count` (`<= 1024`) `i32` glyph coordinate deltas in `deltas[0..count]` and accumulate
the rounded adjustments `((i64(deltas[i]) * scalar_q14 + 8192) >> 14)` into `pts[0..count]`.
Returns `count`, or `-1` without modifying `pts` if `count > 1024` or `|scalar_q14| > 16384`.
