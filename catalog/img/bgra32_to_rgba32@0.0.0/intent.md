# bgra32_to_rgba32@0.0.0

Convert `npixels` (`0..1024`) packed 32-bit BGRA8 pixels from `src[0..4*npixels)` into RGBA8 pixels at `dst[0..4*npixels)` (swapping bytes 0 and 2 per pixel while preserving G and A; also serves as RGBA32 -> BGRA32). Disjoint buffers. Returns `0`.
