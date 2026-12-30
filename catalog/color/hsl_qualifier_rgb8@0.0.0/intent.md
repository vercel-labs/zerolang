# color/hsl_qualifier_rgb8

HSL secondary color qualifier and correction over `npixels` (`0..1024`) packed RGB8 pixels: converts each pixel to HSL (`H ∈ [0, 359]`, `S, L ∈ [0, 255]`), qualifies pixels within circular hue range `h_center ± h_half_width` and `[s_min..s_max]`, `[l_min..l_max]`, and applies `(sat_scale_q8, luma_offset)` to qualified pixels while copying unqualified pixels unchanged.
