# raster_edge_accum@0.0.0

Accumulate exact analytic anti-aliased Q16 coverage deltas for one scanline-clipped edge span `(x0_q8, x1_q8, dy_q8)` into `cov_deltas[0..4*(width+1))` (`(width+1) × i32`, `align: 4`, `width` in `1..2048`, `x0_q8, x1_q8` in `-524288..1048576` Q8 subpixels, signed height `dy_q8` in `-256..256`). Clips horizontally to `[0, width)`, walks every crossed pixel column, and adds exact signed trapezoid area (`sh*(512 - fx0 - fx1) >> 1`) to `cov_deltas[x]` and remainder (`(sh << 8) - area`) to `cov_deltas[x+1]`. Returns `0`.
