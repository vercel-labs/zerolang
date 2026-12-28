# chan/ring_next_idx@0.0.0

Advance a power-of-two ring slot index by one: `(idx + 1) & mask` (`u32`).

- ABI: `rdi = idx` (`u32`), `rsi = mask` (`u32`) -> `rax = next` (`u32`).
- Edge cases: `(0, 15)`->`1`; `(15, 15)`->`0` (wrap); `(0xffffffff, 63)`->`0`; `(0, 0)`->`0`.
