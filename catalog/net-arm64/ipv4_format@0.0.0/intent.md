# net-arm64/ipv4_format@0.0.0

Format a packed big-endian 32-bit IPv4 address `(A << 24) | (B << 16) | (C << 8) | D` as canonical dotted-quad ASCII (`A.B.C.D`, no leading zeros) into a caller-owned writable buffer of at least 15 bytes.

- Returns exact byte count written (`7..15`).
- Bounded loop (4 octets), zero stack bytes, zero callee-saved registers modified.
