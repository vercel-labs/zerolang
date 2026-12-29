# audio/resample_polyphase_f32@0.0.0

Resample `f32` audio from `src[0..src_len)` into `dst[0..out_len)` (`out_len <= 1024`) using a polyphase FIR filter bank `coeffs` (`phases * taps <= 256` `f32` taps) configured by `cfg = { u32 taps, u32 phases, u32 phase_pos_q16, u32 phase_step_q16 }`.

- Pre-validates `taps` in `1..64`, `phases` in `1..256`, `phases * taps <= 256`, `phase_step_q16 >= 1`, and that the final output sample's window `last_int + taps <= src_len`.
- Fails closed (`-1`) without modifying `dst` on invalid configuration or out-of-bounds input span; otherwise returns `out_len`.
