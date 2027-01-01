# img/tonemap_hdr_camera_f32@0.0.0

Camera-grade linear `float32` HDR (`RGBA32F`) to sRGB `BGRA8`/`RGBA8` presentation pass combining exposure scaling, radial optical vignette (`max(0, 1 - vignette * (nx^2 + ny^2))`), Narkowicz ACES filmic highlight rolloff, branchless 3-sqrt sRGB OETF, and deterministic shadow-weighted temporal luminance CMOS sensor grain (`grain_amp * (1 - lum)^2 * hash(x, y, frame_seed)`).

- `src_rgba32f`: readable `w * h * 16` bytes (`RGBA32F`).
- `dst_px8`: writable `w * h * 4` bytes (`BGRA8` when `flags & 1 == 0`, `RGBA8` when `flags & 1 == 1`).
- `w`, `h`: image dimensions (`0..2048`).
- `params`: readable 24-byte struct `[exposure:f32, vignette:f32, grain_amp:f32, frame_seed:u32, alpha_u8:u32, flags:u32]`.
- Returns `w * h` on success, or `0` if `w == 0 || h == 0 || w > 2048 || h > 2048`.
