# icmp/hdr_checksum_be@0.0.0

## x86_64

Read the big-endian `u16` ICMP header checksum at `buf[2..4]` (`0..65535`) when `len >= 4`, else `-1`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = csum` (`-1 | 0..65535`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = csum`.

## wasm32

- ABI: `(buf: i32, len: i32) -> csum: i32`.
