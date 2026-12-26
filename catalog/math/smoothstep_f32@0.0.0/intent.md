# math/smoothstep_f32@0.0.0

Computes the C1 Hermite interpolation `smoothstep(edge0, edge1, x) = t*t*(3 - 2*t)` with `t = clamp((x - edge0) / (edge1 - edge0), 0, 1)`. Supports ascending (`edge0 < edge1`), descending (`edge0 > edge1`), and degenerate (`edge0 == edge1`, returning `x >= edge0 ? 1.0 : 0.0`) edges without NaN.
