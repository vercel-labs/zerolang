# net-arm64/ipv4_is_private@0.0.0

Classify whether a packed big-endian 32-bit IPv4 address `(A << 24) | (B << 16) | (C << 8) | D` falls within an RFC 1918 / RFC 6890 Private-Use block (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`).

- Returns `1` if `ipv4_be32` is RFC 1918 private, `0` otherwise.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
