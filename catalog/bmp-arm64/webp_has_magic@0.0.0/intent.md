# bmp-arm64/webp_has_magic@0.0.0

Detect RFC 9649 RIFF/WEBP image container header.

Checks whether `buf[0..len)` is at least 12 bytes with `buf[0..4] == "RIFF"` and `buf[8..12] == "WEBP"`.
