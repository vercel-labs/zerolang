# mqtt/rem_len_encode@0.0.0

## x86_64

Encode an MQTT v5.0 §1.5.5 Variable Byte Integer (`0..268435455`) into `dst[0..cap)` using 1..4 bytes and return bytes written, or return `0` without modifying memory if `val > 268435455` or `cap` is insufficient.

- ABI: `rdi = dst`, `rsi = cap`, `rdx = val` (`u32`) -> `rax = written` (`0..4`).

## arm64

- ABI: `x0 = dst`, `x1 = cap`, `x2 = val` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32, val: i32) -> written: i32` (`wasm32-browser`, `mem_write`).
