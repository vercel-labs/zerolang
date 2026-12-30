# ntp/tx_frac_be@0.0.0

## x86_64

Read the 32-bit big-endian RFC 5905 §7.3 Transmit Timestamp fraction (buf[44..48]) when `len >= 48`, else `-1`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = frac` (`-1 | 0..4294967295`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = frac`.

## wasm32

- ABI: `(buf: i32, len: i32) -> frac: i64`.
