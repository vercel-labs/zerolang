# audio/clip_detect_count_f32@0.0.0

Audio clipping detector: scans `count` float32 samples against `thresh`, writing `{u32 clipped_count, u32 max_consecutive_run, f32 max_abs_peak}` to `out_stats` and returning `clipped_count`.
