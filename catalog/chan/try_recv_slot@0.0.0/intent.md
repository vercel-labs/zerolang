# chan/try_recv_slot@0.0.0

## x86_64

Return the readable slot index `head & (cap - 1)` (`0..0x7fffffff`) for a power-of-two ring (`cap` in `1..0x80000000`) when `0 < used <= cap`, else `-1`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = slot` (`-1 | 0..2147483647`).

## arm64

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` -> `x0 = slot`.

## wasm32

- ABI: `(head: i32, tail: i32, cap: i32) -> slot: i32`.
