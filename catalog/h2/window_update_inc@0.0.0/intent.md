# h2/window_update_inc@0.0.0

## x86_64

Parse and validate an RFC 9113 §6.9 HTTP/2 `WINDOW_UPDATE` payload at `[payload, payload + len)`: require `len == 4`, decode the big-endian 31-bit window size increment (masking off the reserved R-bit `& 0x7fffffff`), and require increment `!= 0` (else return `-1`).

- ABI: `rdi = payload` (readable, span `rsi`), `rsi = len` -> `rax = inc` (`-1` or `1..2147483647`).

## arm64

Parse and validate a 4-byte HTTP/2 `WINDOW_UPDATE` payload -> `1..2147483647`, or `-1` on invalid length or zero increment.

- ABI: `x0 = payload` (readable, span `x1`), `x1 = len` -> `x0 = inc` (`-1` or `1..2147483647`).

## wasm32

Parse and validate a 4-byte HTTP/2 `WINDOW_UPDATE` payload -> `1..2147483647`, or `-1`.
