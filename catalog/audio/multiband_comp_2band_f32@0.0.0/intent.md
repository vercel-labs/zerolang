# audio/multiband_comp_2band_f32@0.0.0

Two-band crossover multiband audio compressor: splits each float32 sample into complementary low/high bands via one-pole crossover `lp_alpha`, runs independent peak attack/release compressors on each band, sums with `makeup`, and returns `count`.
