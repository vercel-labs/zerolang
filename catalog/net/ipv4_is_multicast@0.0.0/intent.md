# net/ipv4_is_multicast@0.0.0

## x86_64

Return `1` if packed big-endian 32-bit IPv4 address `ipv4_be32` falls in RFC 5771 multicast space (`224.0.0.0/4`, `224.0.0.0`–`239.255.255.255`), else `0`.

- ABI: `rdi = ipv4_be32` (`u32`) -> `rax = is_multicast` (`0 | 1`).
- Edge cases: `223.255.255.255 -> 0`; `224.0.0.0 -> 1`; `239.255.255.255 -> 1`; `240.0.0.0 -> 0`; `255.255.255.255 -> 0`.

## arm64

Return `1` if packed big-endian 32-bit IPv4 address `ipv4_be32` falls in RFC 5771 multicast space (`224.0.0.0/4`, `224.0.0.0`–`239.255.255.255`), else `0`.

- ABI: `x0 = ipv4_be32` (`u32`) -> `x0 = is_multicast` (`0 | 1`).
- Edge cases: `223.255.255.255 -> 0`; `224.0.0.0 -> 1`; `239.255.255.255 -> 1`; `240.0.0.0 -> 0`; `255.255.255.255 -> 0`.
