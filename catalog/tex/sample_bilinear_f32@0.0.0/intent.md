# tex/sample_bilinear_f32@0.0.0

Bilinearly samples a 2D linear `float32` HDR (`RGBA32F`, 16 bytes/pixel) texture at pixel-space coordinates `(u, v)` with edge clamping to `[0, w - 1] × [0, h - 1]` and stores the 4-channel linear `RGBA32F` result into `dst_rgba32f`.

- `src_rgba32f`: readable linear `RGBA32F` texture of `w * h * 16` bytes.
- `w`, `h`: texture dimensions (`1..4096`; invalid/zero returns status `1` without touching `dst_rgba32f`).
- `uv_in`: readable 8-byte `[u_f32, v_f32]` pixel coordinate pair.
- `dst_rgba32f`: writable 16-byte `[r, g, b, a]` output buffer (pointer-out ABI avoids vector return registers across composed calls).
- Returns `0` on success, `1` on invalid dimensions (`w == 0 || h == 0 || w > 4096 || h > 4096`).
