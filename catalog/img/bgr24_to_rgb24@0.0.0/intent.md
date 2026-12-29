# bgr24_to_rgb24@0.0.0

Convert `npixels` (`0..1024`) packed 24-bit BGR8 pixels from `src[0..3*npixels)` into RGB8 pixels at `dst[0..3*npixels)` (swapping bytes 0 and 2 per pixel; also serves as RGB24 -> BGR24). Disjoint buffers. Returns `0`.
