# img/upscale_lanczos3_1d_u8

Self-contained 1D 6-tap normalized Lanczos-3 (`a = 3`) resample/upscale of `src[0..src_len)` into `dst[0..dst_len)` (`0..4096`) at fixed Q16 step `step_q16`, with clamp-to-edge boundaries and zero external LUT. Call horizontally then vertically for 2D Lanczos-3 upscaling.
