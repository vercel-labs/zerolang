# gfx2d/splat_streak_hdr_f32@0.0.0

Draws a continuous sub-pixel anti-aliased motion-blurred streak (or single sub-pixel point splat when `n_steps == 1`) from `(x0, y0)` to `(x1, y1)` additively into a linear `float32` HDR (`RGBA32F`) framebuffer using 2×2 bilinear splats and exact per-step intensity taper (`col *= taper`), clipping out-of-frame samples cleanly.

- `fb_rgba32f`: read-write `w * h * 16` bytes (`RGBA32F`).
- `w`, `h`: framebuffer dimensions (`0..2048`).
- `streak`: readable 40-byte struct `[x0:f32, y0:f32, x1:f32, y1:f32, r:f32, g:f32, b:f32, a:f32, taper:f32, n_steps:u32]`.
- Returns `steps_done = min(n_steps, 256)`, or `0` if `w == 0 || h == 0 || w > 2048 || h > 2048 || n_steps == 0`.
