# chan/is_full@0.0.0

## x86_64

Return `1` if `cap > 0` and wrap-safe queued count `((tail - head) mod 2^32) >= cap`, else `0`.

- ABI: `rdi = head`, `rsi = tail`, `rdx = cap` (`u32`) -> `rax = full` (`0 | 1`).
- Edge cases: `cap == 0` -> `0`; `tail == head` -> `0`; `used == cap` (including wraparound) -> `1`.

## arm64

Return `1` if `cap > 0` and wrap-safe queued count `((tail - head) mod 2^32) >= cap`, else `0`.

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` (`u32`) -> `x0 = full` (`0 | 1`).
- Edge cases: `cap == 0` -> `0`; `tail == head` -> `0`; `used == cap` (including wraparound) -> `1`.

## wasm32

Return `1` if `cap > 0 && ((tail - head) mod 2^32) >= cap`, else `0`.

- ABI: `(head: i32, tail: i32, cap: i32) -> full: i32`.
