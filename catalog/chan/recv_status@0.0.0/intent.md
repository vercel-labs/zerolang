# chan/recv_status@0.0.0

## x86_64

Classify a non-blocking channel `try_recv` state: `3`=invalid (`cap == 0` or `used > cap`), `0`=ready (`used > 0`), `2`=closed_empty (`used == 0 && closed != 0`), `1`=empty_open (`used == 0 && closed == 0`).

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap`, `rcx = closed` (`u32`) -> `rax = status` (`0..3`).

## arm64

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap`, `x3 = closed` -> `x0 = status`.

## wasm32

- ABI: `(head: i32, tail: i32, cap: i32, closed: i32) -> status: i32`.
