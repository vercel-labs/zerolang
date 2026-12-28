# quic-arm64/version_kind@0.0.0

Classify RFC 9000 / RFC 9369 QUIC Long Header version field.

When `len >= 6` and Long Header bit 7 is set (`buf[0] & 0x80 != 0`), classifies `buf[1..5]`: `1`=Version Negotiation (`0x00000000`), `2`=QUIC v1 (`0x00000001`), `3`=QUIC v2 (`0x6b3343cf`), else `0`.
