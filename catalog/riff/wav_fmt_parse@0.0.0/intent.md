# riff/wav_fmt_parse@0.0.0

Parse and validate a WAVE `fmt ` chunk payload (`len >= 16`) from `buf[0..len)`.

- Validates `wFormatTag` (`1` PCM or `3` IEEE float), `nChannels` (`1..8`), `nSamplesPerSec` (`1..384000`), `wBitsPerSample` (`8`, `16`, `24`, or `32`; `32` required for IEEE float), `nBlockAlign == nChannels * (wBitsPerSample / 8)`, and `nAvgBytesPerSec == nSamplesPerSec * nBlockAlign`.
- Writes 24-byte LE struct `{ u32 tag, u32 channels, u32 sample_rate, u32 byte_rate, u32 block_align, u32 bits_per_sample }` to `out` only on success and returns `0`, or `-1` on malformed input.
