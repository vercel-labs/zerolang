# ip-arm64/version_of@0.0.0

Extract 4-bit IP header version nibble.

Extracts `(b0 >> 4) & 0x0f` (`0..15`: `4`=IPv4, `6`=IPv6) from the first byte of an IP packet header.
