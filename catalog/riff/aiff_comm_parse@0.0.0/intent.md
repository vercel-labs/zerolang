# riff/aiff_comm_parse@0.0.0

Parse and validate an AIFF `COMM` chunk payload (`len >= 18`, big-endian) from `buf[0..len)`, including 80-bit IEEE 754 extended-precision sample rate decoding.

- Validates `numChannels` (`1..8`), `sampleSize` (`1..32`), non-negative normal 80-bit IEEE 754 extended `sampleRate` (explicit integer bit set, exponent `16383..16401`), and decoded integer `sampleRate` in `1..384000` Hz.
- Writes 16-byte LE struct `{ u32 channels, u32 num_frames, u32 bits_per_sample, u32 sample_rate }` to `out` only on success and returns `0`, or `-1` on malformed input.
