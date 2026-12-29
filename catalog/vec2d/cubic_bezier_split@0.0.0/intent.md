# cubic_bezier_split@0.0.0

Subdivide a 2D cubic Bézier curve `[x0, y0, x1, y1, x2, y2, x3, y3]` (`ctrl[0..32)`, `8 × i32`, `align: 4`, coords `-16777216..16777216`) at Q12 parameter `t_q12` (`0..4096`, `u = 4096 - t_q12`) via exact de Casteljau subdivision (`lerp(a, b) = (u*a + t*b + 2048) >> 12`). Writes 7 2D points `[L0, L1, L2, M, R1, R2, R3]` (`14 × i32 = 56` bytes, `align: 4`) to disjoint `out[0..56)`. Returns `0`.
