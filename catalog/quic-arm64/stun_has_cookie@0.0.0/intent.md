# quic-arm64/stun_has_cookie@0.0.0

Detect RFC 5389 STUN header zero bits and magic cookie.

Checks whether `buf[0..len)` is at least 20 bytes, has top two bits clear (`buf[0] <= 0x3f`), and carries the RFC 5389 §6 magic cookie `21 12 a4 42` at `buf[4..8]`.
