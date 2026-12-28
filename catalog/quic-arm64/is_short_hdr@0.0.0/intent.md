# quic-arm64/is_short_hdr@0.0.0

Detect RFC 9000 QUIC Short 1-RTT Header first byte.

Returns `1` iff `(b0 & 0xc0) == 0x40` (Header Form bit 7 = 0 and Fixed Bit 6 = 1 per RFC 9000 §17.3), else `0`.
