# grad_radial_t@0.0.0

Compute `n` (`0..1024`) signed Q16 radial gradient parameters into `out_t[0..4*n)` (`n × i32`, `align: 4`) from disjoint `params[0..20)` (`5 × i32 = [dx0_q4, dy0_q4, dstep_x_q4, r0_q4, inv_dr_q20]`, `align: 4`). For each sample `i = 0..n-1` with `dx = dx0_q4 + i*dstep_x_q4`, computes exact integer square root `dist = isqrt(dx*dx + dy0_q4*dy0_q4)` and writes `((dist - r0_q4) * inv_dr_q20 + 8) >> 4`. Returns `0`.
