# mp3/frame_hdr_parse@0.0.0

Parse and validate an ISO/IEC 11172-3 / 13818-3 MPEG-1, MPEG-2, or MPEG-2.5 Layer III 4-byte audio frame header from `buf[0..len)`.

- Validates `len >= 4`, 11-bit frame sync (`0xffe0`), non-reserved MPEG version (`0`, `2`, `3`), Layer III (`1`), non-free/non-bad bitrate index (`1..14`), and non-reserved sample-rate index (`0..2`).
- Computes exact `bitrate_kbps`, `sample_rate`, `channels` (`1` mono or `2` stereo), and `frame_bytes = floor((144000|72000) * bitrate_kbps / sample_rate) + padding`.
- Writes 24-byte LE struct `{ u32 version_id, u32 layer, u32 bitrate_kbps, u32 sample_rate, u32 channels, u32 frame_bytes }` to `out` only on success and returns `frame_bytes`, or `-1` on invalid/truncated input.
