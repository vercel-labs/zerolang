# math/pow_f32@0.0.0

Computes `base ** exp` for `2e-38 <= base <= 1e38` when the result stays in that range, in pure SSE2 via IEEE-754 mantissa/exponent `log2` and `exp2` polynomials, returning `1.0` when `exp == 0` and `0.0` when `base <= 0` and `exp != 0`. A `base` below `2e-38` reads as zero, and a result outside the range flushes to `0.0` or saturates at `3.4028235e38`.
