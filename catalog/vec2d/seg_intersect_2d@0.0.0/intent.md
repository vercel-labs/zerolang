# seg_intersect_2d@0.0.0

Classify the exact 2D intersection of two line segments `A=(ax0,ay0)-(ax1,ay1)` and `B=(bx0,by0)-(bx1,by1)` in `segs[0..32)` (`8 × i32`, `align: 4`, coords `-32768..32767`) using exact 64-bit integer cross products. Writes 4 signed 64-bit values `[t_num, denom, u_num, cross_sign]` (`32` bytes, `align: 8`) to disjoint `out[0..32)` where `denom >= 0` and `t = t_num / denom`, `u = u_num / denom` when non-parallel (`0`s when parallel). Returns `0` (disjoint), `1` (proper or endpoint intersection), or `2` (collinear overlapping).
