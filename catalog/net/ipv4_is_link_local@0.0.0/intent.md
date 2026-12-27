# net/ipv4_is_link_local@0.0.0

Return `1` if packed big-endian 32-bit IPv4 address `ipv4_be32` falls in RFC 3927 link-local space (`169.254.0.0/16`), else `0`.

- ABI: `rdi = ipv4_be32` (`u32`) -> `rax = is_link_local` (`0 | 1`).
- Edge cases: `169.253.255.255 -> 0`; `169.254.0.0 -> 1`; `169.254.169.254 -> 1`; `169.254.255.255 -> 1`; `169.255.0.0 -> 0`.
