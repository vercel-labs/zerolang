# quad_bezier_flatten@0.0.0

Flatten a 2D quadratic Bézier curve `[x0, y0, x1, y1, x2, y2]` (`ctrl[0..24)`, `6 × i32`, `align: 4`, coords `-16777216..16777216`) into `n_segs + 1` vertices (`n_segs` in `1..128`, Q14 step `dt_q14` in `1..16384`) at disjoint `out[0..8*(n_segs+1))` (`align: 4`). Vertex `0` is exact `(x0, y0)`, vertex `n_segs` is exact `(x2, y2)`, and interior vertices `k = 1..n_segs-1` evaluate `t = min(16384, k * dt_q14)` via exact rounded Q14 Bernstein evaluation `((u*u*p0 + 2*u*t*p1 + t*t*p2) + (1 << 27)) >> 28`. Returns `n_segs + 1`.
