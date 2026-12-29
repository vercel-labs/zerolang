# point_in_poly_winding@0.0.0

Compute the exact signed Dan Sunday winding number of a closed 2D polygon `pts[0..8*n)` (`n` in `3..512`, `n × (i32 x, i32 y)`, `align: 4`, coords `-16777216..16777216`) around query point `(px, py)` (`-16777216..16777216`) using exact 64-bit edge cross products. Returns `0` outside, nonzero inside under the nonzero fill rule, and odd inside under the even-odd fill rule.
