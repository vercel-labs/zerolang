# img/bloom_hdr_f32@0.0.0

4-mode linear `float32` HDR (`RGBA32F`) optical bloom & halation pass with zero 8-bit SDR highlight clipping:

- `mode = 0` (**bright-pass + filmic soft-shoulder**): extracts HDR peak `m = max(r, g, b)`, computes `excess = max(0, m - threshold)`, compresses via `soft = excess / (1 + knee_k * excess)`, and scales RGB by `soft / max(m, 1e-12)`.
- `mode = 1` (**horizontal 5-tap Atrous/Gaussian blur**): `[1, 4, 6, 4, 1] / 16` at stride `step` (`1..64`) with clamped edge overscan.
- `mode = 2` (**vertical 5-tap Atrous/Gaussian blur**): `[1, 4, 6, 4, 1] / 16` at stride `step` (`1..64`) with clamped edge overscan.
- `mode = 3` (**additive HDR composite**): `dst[i] += strength * src[i]`.

- `src_rgba32f`: readable `w * h * 16` bytes (`RGBA32F`).
- `dst_rgba32f`: read-write `w * h * 16` bytes (`RGBA32F`, disjoint from `src_rgba32f`).
- `w`, `h`: image dimensions (`0..2048`).
- `params`: readable 24-byte struct `[mode:u32, step:u32, threshold:f32, knee_k:f32, strength:f32, reserved:f32]`.
- Returns `w * h` on success, or `0` if `w == 0 || h == 0 || w > 2048 || h > 2048 || mode > 3`.
