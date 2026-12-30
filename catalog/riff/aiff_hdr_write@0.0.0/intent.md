# riff/aiff_hdr_write@0.0.0

Write a complete 54-byte big-endian `FORM`/`AIFF` header (`FORM` + 18-byte `COMM` with IEEE-754 80-bit extended sample rate + 8-byte `SSND` subheader) into `dst[0..dst_len)`.

- Validates `dst_len >= 54`, `sample_rate in 1..384000`, `channels in 1..8`, `bits_per_sample in {8, 16, 24, 32}`, and `num_frames <= 0x03ffffff`.
- Returns `54` on success, `-1` on invalid parameters (failing closed without modifying `dst`).
