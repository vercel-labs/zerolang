# net-arm64/ipv4_is_loopback@0.0.0

Classify whether a packed big-endian 32-bit IPv4 address `(A << 24) | (B << 16) | (C << 8) | D` falls within the RFC 6890 / RFC 1122 loopback block (`127.0.0.0/8`).

- Returns `1` if `ipv4_be32` is in `127.0.0.0/8`, `0` otherwise.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
