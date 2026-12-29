# rtp-arm64/version_is_2@0.0.0

Detect RFC 3550 RTP/RTCP version 2 header first byte.

Returns `1` iff `(b0 & 0xc0) == 0x80` (2-bit version field == 2 per RFC 3550 §5.1), else `0`.
