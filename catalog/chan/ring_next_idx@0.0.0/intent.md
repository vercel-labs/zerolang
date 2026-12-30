# chan/ring_next_idx@0.0.0

## x86_64

Advance a power-of-two ring slot index by one: `(idx + 1) & mask` (`u32`).

- ABI: `rdi = idx` (`u32`), `rsi = mask` (`u32`) -> `rax = next` (`u32`).
- Edge cases: `(0, 15)`->`1`; `(15, 15)`->`0` (wrap); `(0xffffffff, 63)`->`0`; `(0, 0)`->`0`.

## arm64

Advance a power-of-two ring slot index by one: `(idx + 1) & mask` (`u32`).

- ABI: `x0 = idx` (`u32`), `x1 = mask` (`u32`) -> `x0 = next` (`u32`).
- Edge cases: `(0, 15)`->`1`; `(15, 15)`->`0` (wrap); `(0xffffffff, 63)`->`0`; `(0, 0)`->`0`.

## wasm32

Return `(idx + 1) & mask` (`u32`).

- ABI: `(idx: i32, mask: i32) -> next: i32`.
