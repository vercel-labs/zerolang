# net/ipv4_cidr_mask@0.0.0

## x86_64

Compute the packed big-endian 32-bit IPv4 CIDR subnet mask for `prefix_len` (`0..32`, returning `0` for `/0` and `0xFFFFFFFF` for `/32`).

- ABI: `rdi = prefix_len` (`0..32`) -> `rax = mask` (`u32`).
- Edge cases: `0 -> 0x00000000`; `1 -> 0x80000000`; `8 -> 0xFF000000`; `16 -> 0xFFFF0000`; `24 -> 0xFFFFFF00`; `31 -> 0xFFFFFFFE`; `32 -> 0xFFFFFFFF`.

## arm64

Compute the packed big-endian 32-bit IPv4 CIDR subnet mask for `prefix_len` (`0..32`, returning `0` for `/0` and `0xFFFFFFFF` for `/32`).

- ABI: `x0 = prefix_len` (`0..32`) -> `x0 = mask` (`u32`).
- Edge cases: `0 -> 0x00000000`; `1 -> 0x80000000`; `8 -> 0xFF000000`; `16 -> 0xFFFF0000`; `24 -> 0xFFFFFF00`; `31 -> 0xFFFFFFFE`; `32 -> 0xFFFFFFFF`.
