# ogg/vorbis_id_hdr_parse@0.0.0

Parse and validate a 30-byte Vorbis I identification header packet from `buf[0..len)`.

- Validates `len >= 30`, packet type `0x01`, `"vorbis"` magic, `vorbis_version == 0`, `channels >= 1`, `sample_rate > 0`, `blocksize_0` and `blocksize_1` exponents in `6..13` (`64..8192`) with `bs0 <= bs1`, and framing bit `buf[29] & 1 == 1`.
- Writes 24-byte LE struct `{ u32 channels, u32 sample_rate, u32 bitrate_nom, u32 blocksize_0, u32 blocksize_1, u32 bitrate_max }` to `out` only on success and returns `0`, or `-1` on malformed/truncated input.
