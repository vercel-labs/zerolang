# math/log_f32@0.0.0

Computes the single-precision natural logarithm `ln(x)` via IEEE-754 exponent extraction, mantissa normalization to `[sqrt(0.5), sqrt(2)]`, a degree-9 `atanh` polynomial in `t = (m - 1)/(m + 1)`, and Cody-Waite `e * ln(2)` reconstruction. Clamps inputs below `2^-126` (`1.17549435e-38`) so output is always finite.
