# rast/tri_edge_setup@0.0.0

Computes 2D screen-space triangle Pineda edge-function coefficients `[A0,B0,C0, A1,B1,C1, A2,B2,C2]`, signed twice-area `area2`, and bounding box `[min_x, min_y, max_x, max_y]` (+ 2 zero pad words, 64 bytes total) from `verts = [x0,y0, x1,y1, x2,y2]` (24 bytes). Returns `1` if front-facing (`area2 > 0`), else `0`.
