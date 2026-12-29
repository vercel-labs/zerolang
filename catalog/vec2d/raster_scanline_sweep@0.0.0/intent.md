# raster_scanline_sweep@0.0.0

Sweep `width` (`0..4096`) signed Q16 analytic coverage deltas `cov_deltas[0..4*width)` (`i32`, `align: 4`, where `65536` = full pixel) via 64-bit signed prefix sum into disjoint 8-bit anti-aliased coverage `out_cov[0..width)`, applying SVG/Canvas fill rule `rule`: `0 = nonzero` (`v = min(65536, |acc|)`), `1 = evenodd` (`v = |acc| & 131071; if (v > 65536) v = 131072 - v`), then `out_cov[x] = (v * 255 + 32768) >> 16`. Returns `0`.
