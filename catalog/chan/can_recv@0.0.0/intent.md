# chan/can_recv@0.0.0

## x86_64

Return `1` if bounded channel has at least one valid queued item (`cap > 0 && 0 < ((tail - head) mod 2^32) <= cap`), else `0`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = ok` (`0 | 1`).

## arm64

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` -> `x0 = ok`.

## wasm32

- ABI: `(head: i32, tail: i32, cap: i32) -> ok: i32`.
