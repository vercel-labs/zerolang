# mqtt/write_pingreq@0.0.0

## x86_64

Write a 2-byte MQTT PINGREQ control packet (`c0 00`) to `dst[0..cap)` when `cap >= 2` and return `2`, else leave memory unchanged and return `0`.

- ABI: `rdi = dst`, `rsi = cap` -> `rax = written` (`0 | 2`).

## arm64

- ABI: `x0 = dst`, `x1 = cap` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32) -> written: i32` (`wasm32-browser`, `mem_write`).
