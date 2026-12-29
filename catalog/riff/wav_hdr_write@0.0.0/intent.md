# riff/wav_hdr_write@0.0.0

Write a canonical 44-byte RIFF/WAVE header for PCM (`tag = 1`) or IEEE float (`tag = 3`) audio into `dst[0..cap)`.

- Reads 16-byte LE `fmt` struct `{ u32 tag, u32 channels, u32 sample_rate, u32 bits_per_sample }`.
- Validates `cap >= 44`, `data_bytes <= 0x7fffffd0`, `tag` in `{1, 3}`, `channels` in `1..8`, `sample_rate` in `1..384000`, and `bits_per_sample` in `{8, 16, 24, 32}` (`32` required when `tag == 3`).
- Returns `44` on success, or `-1` without modifying `dst` on invalid arguments.
