# img/displace_map_rgb8

Apply a 2D displacement map warp over a `w × h` packed RGB8 image (`w * h <= npixels <= 1024`) using per-pixel signed 8-bit offsets `(dx, dy)` in `disp[2*npixels]` scaled by `scale_q4`, with clamp-to-edge boundaries.
