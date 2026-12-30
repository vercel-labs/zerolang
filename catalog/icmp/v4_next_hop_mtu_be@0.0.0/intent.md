# icmp/v4_next_hop_mtu_be@0.0.0

## x86_64

Read the RFC 1191 big-endian `u16` Next-Hop MTU at `buf[6..8]` when `len >= 8`, `buf[0] == 3` (Dest Unreachable), and `buf[1] == 4` (Fragmentation Needed), else `-1`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = mtu` (`-1 | 0..65535`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = mtu`.

## wasm32

- ABI: `(buf: i32, len: i32) -> mtu: i32`.
