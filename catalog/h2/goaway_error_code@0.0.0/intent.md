# h2/goaway_error_code@0.0.0

## x86_64

Extract the big-endian 32-bit RFC 9113 §6.8 HTTP/2 `GOAWAY` error code from `payload[4..8)` of a `>= 8`-byte `GOAWAY` payload at `[payload, payload + len)`, or return `-1` if `len < 8`.

- ABI: `rdi = payload` (readable, span `rsi`), `rsi = len` -> `rax = error_code` (`-1` or `0..4294967295`).

## arm64

Extract the big-endian 32-bit `GOAWAY` error code from `payload[4..8)` (`len >= 8`), or return `-1`.

- ABI: `x0 = payload` (readable, span `x1`), `x1 = len` -> `x0 = error_code` (`-1` or `0..4294967295`).

## wasm32

Extract the big-endian 32-bit `GOAWAY` error code from `payload[4..8)` (`len >= 8`) as `i64` (`0..4294967295`), or return `-1`.
