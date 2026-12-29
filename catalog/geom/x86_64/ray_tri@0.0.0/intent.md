# geom/ray_tri@0.0.0

Intersects a 3D ray with a triangle in `(v0, e1, e2)` edge form using the double-sided Moller-Trumbore algorithm. Returns hit flag `1` and `(t, u, v, 0)` when `|det| >= 1e-8`, `u >= 0`, `v >= 0`, `u + v <= 1`, and `0 <= t <= tmax`. Returns `0` and `(0, 0, 0, 0)` on miss or NaN.
