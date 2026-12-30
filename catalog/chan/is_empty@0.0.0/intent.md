# chan/is_empty@0.0.0

## x86_64

Return `1` if bounded ring queue is empty (`head == tail`), else `0`.

- ABI: `rdi = head` (`u32`), `rsi = tail` (`u32`) -> `rax = empty` (`0 | 1`).

## arm64

- ABI: `x0 = head`, `x1 = tail` -> `x0 = empty`.

## wasm32

- ABI: `(head: i32, tail: i32) -> empty: i32`.
