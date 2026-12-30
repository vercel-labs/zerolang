# tcp/seq_num@0.0.0

## x86_64

Extract the big-endian 32-bit RFC 9293 §3.1 TCP sequence number at `buf[4..8)` when `len >= 20`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = seq` (`-1 | 0..4294967295`).

## arm64

Extract the big-endian 32-bit RFC 9293 §3.1 TCP sequence number at `buf[4..8)` when `len >= 20`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = seq` (`-1 | 0..4294967295`).

## wasm32

Extract the big-endian 32-bit RFC 9293 §3.1 TCP sequence number at `buf[4..8)` as unsigned `i64` (`0..4294967295`) when `len >= 20` and within 64 KiB linear memory, else `-1`.
