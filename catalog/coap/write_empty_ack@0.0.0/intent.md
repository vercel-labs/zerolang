# coap/write_empty_ack@0.0.0

## x86_64

Write a 4-byte RFC 7252 §3 CoAP v1 Empty ACK (`60 00 mid_hi mid_lo`) into `dst[0..cap)` when `cap >= 4` and return `4`, else leave memory unchanged and return `0`.

- ABI: `rdi = dst`, `rsi = cap`, `rdx = mid` (`0..65535`) -> `rax = written` (`0 | 4`).

## arm64

- ABI: `x0 = dst`, `x1 = cap`, `x2 = mid` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32, mid: i32) -> written: i32` (`wasm32-browser`, `mem_write`).
