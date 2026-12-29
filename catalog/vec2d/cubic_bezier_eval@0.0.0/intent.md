# cubic_bezier_eval@0.0.0

Evaluate a 1D cubic Bézier curve `B(t) = u^3*p0 + 3*u^2*t*p1 + 3*u*t^2*p2 + t^3*p3` at Q12 parameter `t_q12` (`0..4096`, `u = 4096 - t_q12`) for signed 32-bit coordinates `p0, p1, p2, p3` (`-16777216..16777216`), using exact 64-bit integer arithmetic with nearest rounding `(acc + (1 << 35)) >> 36`. Preserves exact endpoints `B(0) = p0` and `B(4096) = p3`.
