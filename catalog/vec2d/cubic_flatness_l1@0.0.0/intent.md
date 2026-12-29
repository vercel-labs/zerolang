# cubic_flatness_l1@0.0.0

Compute the Wang/Hain L1 flatness upper bound `max(|2*x1 - x0 - x2|, |2*x2 - x1 - x3|, |2*y1 - y0 - y2|, |2*y2 - y1 - y3|)` for a 2D cubic Bézier curve given as 8 signed 32-bit coordinates `[x0, y0, x1, y1, x2, y2, x3, y3]` at `ctrl[0..32)` (`align: 4`). Returns the exact nonnegative integer flatness error (`0` for uniformly spaced collinear control points).
