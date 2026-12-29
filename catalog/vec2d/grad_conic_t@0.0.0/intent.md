# grad_conic_t@0.0.0

Compute `n` (`0..1024`) unsigned Q16 conic (sweep) gradient parameters in `[0, 65535]` (full turn `65536 = 2*pi`) into `out_t[0..4*n)` (`n × i32`, `align: 4`) from disjoint `params[0..16)` (`4 × i32 = [dx0, dy0, dstep_x, angle0_q16]`, `align: 4`). Uses exact 8-octant folding with minimax integer `atan` polynomial `oct = r + ((((8192 - r)*r) >> 13) * 2848 >> 13)` where `r = (min(|dx|,|dy|) << 13) / max(|dx|,|dy|)` (exact at all 8 cardinal/diagonal directions, `< 0.22°` max error), returning `(ang - angle0_q16) & 65535`. Returns `0`.
