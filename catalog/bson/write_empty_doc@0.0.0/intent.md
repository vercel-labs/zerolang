# bson/write_empty_doc@0.0.0

## x86_64

Write the canonical 5-byte empty BSON document (`05 00 00 00 00`) into `dst[0..cap)` when `cap >= 5` and return `5`; otherwise leave memory unchanged and return `0`.

- ABI: `rdi = dst`, `rsi = cap` (`0..65536`) -> `rax = written` (`0 | 5`).

## arm64

- ABI: `x0 = dst`, `x1 = cap` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32) -> written: i32` (`wasm32-browser`, `mem_write`).
