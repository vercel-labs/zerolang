# net-arm64/ipv4_is_private AArch64 convention

- `x0`: unsigned 32-bit packed big-endian IPv4 address (`(A << 24) | (B << 16) | (C << 8) | D`, `0..4294967295`).
- Returns `1` in `x0` if address is in `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`; otherwise `0`.
- Clobbers: x0, x1, x2, flags. Preserves: x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp.
