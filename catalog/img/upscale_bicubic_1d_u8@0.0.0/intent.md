# img/upscale_bicubic_1d_u8

1D Catmull-Rom bicubic resample/upscale of `src[0..src_len)` into `dst[0..dst_len)` (`0..4096`) at fixed Q16 step `step_q16`, using exact Q9 Catmull-Rom weights summing to 512 and clamp-to-edge boundaries. Call horizontally then vertically for 2D bicubic upscaling.
