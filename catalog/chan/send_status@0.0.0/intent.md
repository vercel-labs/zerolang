# chan/send_status@0.0.0

## x86_64

Classify a non-blocking channel `try_send` state: `3`=invalid (`cap == 0` or `used > cap`), `2`=closed (`closed != 0`), `1`=full (`used == cap`), `0`=ready.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap`, `rcx = closed` (`u32`) -> `rax = status` (`0..3`).

## arm64

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap`, `x3 = closed` -> `x0 = status`.

## wasm32

- ABI: `(head: i32, tail: i32, cap: i32, closed: i32) -> status: i32`.
