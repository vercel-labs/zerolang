# quic-arm64/long_pkt_type@0.0.0

Extract 2-bit RFC 9000 QUIC Long Packet Type field.

Extracts `(b0 >> 4) & 3` (`0`=Initial, `1`=0-RTT, `2`=Handshake, `3`=Retry) from a QUIC Long Header first byte.
