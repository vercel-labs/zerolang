# tcp/dst_port@0.0.0

## x86_64

Extract the big-endian 16-bit RFC 9293 §3.1 TCP destination port at `buf[2..4)` when `len >= 20`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = port` (`-1 | 0..65535`).

## arm64

Extract the big-endian 16-bit RFC 9293 §3.1 TCP destination port at `buf[2..4)` when `len >= 20`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = port` (`-1 | 0..65535`).

## wasm32

Extract the big-endian 16-bit RFC 9293 §3.1 TCP destination port at `buf[2..4)` when `len >= 20` and within 64 KiB linear memory, else `-1`.
