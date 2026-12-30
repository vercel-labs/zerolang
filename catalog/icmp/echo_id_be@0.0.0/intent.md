# icmp/echo_id_be@0.0.0

## x86_64

Return the big-endian `u16` Echo Identifier (`0..65535`) at `buf[4..6]` when `len >= 8`, `buf[1] == 0`, and `buf[0]` is ICMPv4/v6 Echo Request/Reply (`0, 8, 128, 129`), else `-1`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = id` (`-1 | 0..65535`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = id`.

## wasm32

- ABI: `(buf: i32, len: i32) -> id: i32`.
