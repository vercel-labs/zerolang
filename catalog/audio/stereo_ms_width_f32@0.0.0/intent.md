# audio/stereo_ms_width_f32@0.0.0

In-place Mid/Side stereo imaging processor: converts interleaved `(L, R)` float32 frames to Mid/Side, scales Side by `width` (`0`=mono, `1`=unity, `>1`=wide), reconstructs L/R with trim gains `gain_l`, `gain_r`, and returns `frames`.
