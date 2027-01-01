# shade/water_ssr_reflect_2d_f32@0.0.0

Composites a `w × h` (`1..2048 × 1..2048`) linear `float32` HDR (`RGBA32F`) frame with perspective-foreshortened planar screen-space water reflections below `horizon_y` (`0 <= horizon_y < h`), copying sky rows `0 .. horizon_y - 1` verbatim from `src_hdr` to `dst_hdr` and reflecting water rows `horizon_y .. h - 1` with dual parabolic ripple perturbation, Schlick Fresnel grazing reflectance (`f0 + (1 - f0) * (1 - v_norm)^5`), and RGB deep-water color attenuation, using zero external `rodata`.

- `src_hdr`: readable `w * h * 16` bytes (`RGBA32F`).
- `dst_hdr`: writable `w * h * 16` bytes (`RGBA32F`, disjoint from `src_hdr`).
- `params`: readable 32-byte `[horizon_y:u32, ripple_amp:f32, ripple_freq:f32, phase:f32, atten_r:f32, atten_g:f32, atten_b:f32, f0:f32]`.
- Returns `(h - horizon_y) * w` water pixels reflected (`0` on invalid dimensions or `horizon_y >= h`).
