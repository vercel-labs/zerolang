# net/ipv4_in_cidr@0.0.0

## x86_64

Return `1` if packed big-endian 32-bit IPv4 address `addr` belongs to CIDR block `net/prefix_len` (`prefix_len` in `0..32`), else `0`.

- ABI: `rdi = addr` (`u32`), `rsi = net` (`u32`), `rdx = prefix_len` (`0..32`) -> `rax = in_cidr` (`0 | 1`).
- Edge cases: `/0` matches all addresses; `/32` requires exact equality; host bits in `net` are ignored.

## arm64

Return `1` if packed big-endian 32-bit IPv4 address `addr` belongs to CIDR block `net/prefix_len` (`prefix_len` in `0..32`), else `0`.

- ABI: `x0 = addr` (`u32`), `x1 = net` (`u32`), `x2 = prefix_len` (`0..32`) -> `x0 = in_cidr` (`0 | 1`).
- Edge cases: `/0` matches all addresses; `/32` requires exact equality; host bits in `net` are ignored.
