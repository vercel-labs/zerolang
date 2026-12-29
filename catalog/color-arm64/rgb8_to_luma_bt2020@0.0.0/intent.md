# rgb8_to_luma_bt2020@0.0.0

Compute ITU-R BT.2020 Q14 luminance `Y = (4304*R + 11108*G + 972*B + 8192) >> 14` across `npixels` (`0..1024`) packed RGB8 pixels `src[0..3*npixels)` into `dst[0..npixels)`. Preserves exact `0 -> 0` and `255 -> 255`. Disjoint buffers. Returns `0`.
