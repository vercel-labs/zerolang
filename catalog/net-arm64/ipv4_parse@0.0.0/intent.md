# net-arm64/ipv4_parse@0.0.0

Parse a strict dotted-quad IPv4 address (`A.B.C.D`, each octet `0..255` with no leading zeros and no trailing bytes) in `[buf, buf + len)`. Returns the big-endian 32-bit address `(A<<24)|(B<<16)|(C<<8)|D` in `x0`, or `-1` if invalid.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `ipv4_be32`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 184 bytes.
- Parity counterpart of `net/ipv4_parse@0.0.0`.
