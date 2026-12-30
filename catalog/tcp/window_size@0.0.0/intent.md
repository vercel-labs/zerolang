# tcp/window_size@0.0.0

## x86_64

Extract the big-endian 16-bit RFC 9293 §3.1 TCP receive window size at `buf[14..16)` when `len >= 20`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = win` (`-1 | 0..65535`).

## arm64

Extract the big-endian 16-bit RFC 9293 §3.1 TCP receive window size at `buf[14..16)` when `len >= 20`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = win` (`-1 | 0..65535`).

## wasm32

Extract the big-endian 16-bit RFC 9293 §3.1 TCP receive window size at `buf[14..16)` when `len >= 20` and within 64 KiB linear memory, else `-1`.
