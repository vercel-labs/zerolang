# quic-arm64/is_long_hdr@0.0.0

Detect RFC 9000 QUIC Long Header first byte.

Returns `1` iff `(b0 & 0xc0) == 0xc0` (Header Form bit 7 = 1 and Fixed Bit 6 = 1 per RFC 9000 §17.2), else `0`.
