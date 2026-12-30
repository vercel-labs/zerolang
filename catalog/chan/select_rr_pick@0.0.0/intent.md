# chan/select_rr_pick@0.0.0

## x86_64

Fair round-robin `select` arm picker over 8 channels: given `ready_mask` (`0..255`) and cursor `start` (`0..7`), return the first set bit index `(start + k) & 7` (`k = 0..7`), or `-1` if `ready_mask == 0`.

- ABI: `rdi = ready_mask` (`0..255`), `rsi = start` (`0..7`) -> `rax = arm` (`-1 | 0..7`).

## arm64

- ABI: `x0 = ready_mask`, `x1 = start` -> `x0 = arm`.

## wasm32

- ABI: `(ready_mask: i32, start: i32) -> arm: i32`.
