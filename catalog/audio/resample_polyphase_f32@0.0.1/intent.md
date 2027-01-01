# audio/resample_polyphase_f32@0.0.1

Cap-lifted polyphase FIR audio resampler supporting dynamic `src` span up to `src_len <= 262,144` f32 samples (5.46 s @ 48 kHz, 1 MiB) and `out_len <= 65,536` f32 samples across `x86_64`, `arm64`, and 16 MiB static multi-page `wasm32` (`min_pages: 256, max_pages: 256`).
