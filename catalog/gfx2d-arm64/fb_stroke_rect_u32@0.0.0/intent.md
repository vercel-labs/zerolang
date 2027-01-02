# gfx2d-arm64/fb_stroke_rect_u32@0.0.0

Draws the 1-pixel border of a rectangle packed as `size_wh=(h<<32)|w` starting at index `start_idx` with row stride `stride` and 32-bit BGRX8888 `color` inside a `count`-pixel framebuffer at `dst`, clipping at `count` and returning pixels written.
