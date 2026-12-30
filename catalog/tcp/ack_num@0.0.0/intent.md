# tcp/ack_num@0.0.0

## x86_64

Extract the big-endian 32-bit RFC 9293 §3.1 TCP acknowledgment number at `buf[8..12)` when `len >= 20`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ack` (`-1 | 0..4294967295`).

## arm64

Extract the big-endian 32-bit RFC 9293 §3.1 TCP acknowledgment number at `buf[8..12)` when `len >= 20`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ack` (`-1 | 0..4294967295`).

## wasm32

Extract the big-endian 32-bit RFC 9293 §3.1 TCP acknowledgment number at `buf[8..12)` as unsigned `i64` (`0..4294967295`) when `len >= 20` and within 64 KiB linear memory, else `-1`.
