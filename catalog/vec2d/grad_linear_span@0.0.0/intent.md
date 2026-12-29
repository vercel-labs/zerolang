# grad_linear_span@0.0.0

Render `n` (`0..1024`) RGBA8 pixels into `dst[0..4*n)` along a linear gradient with start Q16 parameter `t0_q16`, per-pixel step `dt_q16`, spread mode `spread` (`0=pad`, `1=repeat`, `2=reflect`), and disjoint 256-entry RGBA8 color ramp `ramp[0..1024)` (`align: 4`). Applies spread folding to `[0..65535]` and performs exact 8-bit sub-entry linear interpolation `(c0*(256 - frac) + c1*frac + 128) >> 8` between `ramp[idx]` and `ramp[min(255, idx+1)]`. Returns `0`.
