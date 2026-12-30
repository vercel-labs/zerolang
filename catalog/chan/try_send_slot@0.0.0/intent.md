# chan/try_send_slot@0.0.0

## x86_64

Return the writable slot index `tail & (cap - 1)` (`0..0x7fffffff`) for a power-of-two ring (`cap` in `1..0x80000000`) when open (`closed == 0`) and not full, else `-1`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap`, `rcx = closed` (`u32`) -> `rax = slot` (`-1 | 0..2147483647`).

## arm64

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap`, `x3 = closed` -> `x0 = slot`.

## wasm32

- ABI: `(head: i32, tail: i32, cap: i32, closed: i32) -> slot: i32`.
