# font/glyph_edge_coverage_row

Accumulate the analytic signed Q16 coverage delta of a single glyph outline edge
`edge_q8 = [x0, y0, x1, y1]` (4 × `i32` in 24.8 fixed point, `256 = 1 px`) onto
scanline `y_px` in `cov[0..width]` (`i32`, `width <= 1024`).
Clips vertically to `[y_px * 256, (y_px + 1) * 256]`, evaluates the midpoint intersection
`xm`, and adds `dir * dy * (256 - fx)` to `cov[px]` and `dir * dy * fx` to `cov[px + 1]`
(with left-clip accumulation at `cov[0]` when `px < 0`).
Returns `1` if the edge intersected the scanline, `0` otherwise, or `-1` if `width > 1024`.
