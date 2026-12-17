# geom/sdf_round_box@0.0.0

Evaluates the exact signed distance from a 3D point `p` to an axis-aligned rounded box centered at the origin with half-extents `b` and corner rounding radius `r`: `length(max(abs(p) - b, 0)) + min(max(q.x, q.y, q.z), 0) - r`.
