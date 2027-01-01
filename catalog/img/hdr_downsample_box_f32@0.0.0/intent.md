# img/hdr_downsample_box_f32@0.0.0

Downsamples a `(2 * dst_w) × (2 * dst_h)` linear `float32` HDR (`RGBA32F`) image by 2×2 box averaging into a `dst_w × dst_h` linear `RGBA32F` buffer without SDR clamping.

- `src_rgba32f`: readable linear `RGBA32F` source buffer of `dst_w * dst_h * 64` bytes (`(2 * dst_w) × (2 * dst_h)` pixels).
- `dst_rgba32f`: writable linear `RGBA32F` destination buffer of `dst_w * dst_h * 16` bytes (`dst_w × dst_h` pixels).
- `dst_w`, `dst_h`: output dimensions (`0..2048`; supports up to 4096×4096 -> 2048×2048 HDR).
- Returns `dst_w * dst_h` (pixels written), or `0` if `dst_w == 0 || dst_h == 0 || dst_w > 2048 || dst_h > 2048`.
