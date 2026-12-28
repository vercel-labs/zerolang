# bgp-arm64/socks5_is_greeting@0.0.0

Validate RFC 1928 SOCKS5 client authentication greeting.

Checks whether `buf[0..len)` is at least 3 bytes, has version `buf[0] == 5`, `NMETHODS = buf[1] >= 1`, and `len >= 2 + NMETHODS`.
