# icmp/v6_ptb_mtu_be@0.0.0

## x86_64

Read the RFC 4443 §3.2 big-endian `u32` Packet Too Big MTU at `buf[4..8]` when `len >= 8`, `buf[0] == 2`, and `buf[1] == 0`, else `-1`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = mtu` (`-1 | 0..4294967295`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = mtu`.

## wasm32

- ABI: `(buf: i32, len: i32) -> mtu: i64`.
