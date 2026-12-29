# quad_bezier_eval@0.0.0

Evaluate a 1D quadratic Bézier curve `B(t) = ((1-t)^2 * p0 + 2*t*(1-t)*p1 + t^2 * p2)` at Q14 parameter `t_q14` (`0..16384`) for signed 32-bit coordinates `p0, p1, p2` (`-16777216..16777216`), using exact 64-bit integer arithmetic with nearest rounding `((u*u*p0 + 2*u*t*p1 + t*t*p2) + (1 << 27)) >> 28` where `u = 16384 - t_q14`. Preserves exact endpoints `B(0) = p0` and `B(16384) = p2`.
