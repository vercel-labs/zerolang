# net-arm64/ipv4_is_cgnat@0.0.0

Return `1` if packed big-endian 32-bit IPv4 address `ipv4_be32` falls in RFC 6598 Shared Address Space / CGNAT (`100.64.0.0/10`, `100.64.0.0`–`100.127.255.255`), else `0`.

- ABI: `x0 = ipv4_be32` (`u32`) -> `x0 = is_cgnat` (`0 | 1`).
- Edge cases: `100.63.255.255 -> 0`; `100.64.0.0 -> 1`; `100.100.100.100 -> 1`; `100.127.255.255 -> 1`; `100.128.0.0 -> 0`.
