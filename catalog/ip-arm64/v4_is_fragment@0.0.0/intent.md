# ip-arm64/v4_is_fragment@0.0.0

Detect fragmented RFC 791 IPv4 datagram header.

Returns `1` iff `len >= 20`, IP version == 4, and either the More Fragments (MF) bit (`buf[6] & 0x20`) or 13-bit fragment offset (`((buf[6] & 0x1f) << 8) | buf[7]`) is nonzero, else `0`.
