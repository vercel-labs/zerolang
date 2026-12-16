# math/pow_f32@0.0.0

Computes `base ** exp` for `base >= 0` in pure SSE2 via IEEE-754 mantissa/exponent `log2` and `exp2` polynomials, returning `1.0` when `exp == 0` and `0.0` when `base <= 0` and `exp != 0`.
