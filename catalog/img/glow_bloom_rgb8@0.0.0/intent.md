# img/glow_bloom_rgb8

Apply thresholded photographic glow/bloom screen composite over `npixels` (`0..1024`) packed RGB8 pixels: computes BT.709 luminance of `blur[i]`, scales excess above `threshold` by `intensity_q8`, and screen-blends onto `src[i]` into `dst[i]`.
