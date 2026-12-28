# chan-arm64/is_full@0.0.0

Return `1` if `cap > 0` and wrap-safe queued count `((tail - head) mod 2^32) >= cap`, else `0`.

- ABI: `x0 = head`, `x1 = tail`, `x2 = cap` (`u32`) -> `x0 = full` (`0 | 1`).
- Edge cases: `cap == 0` -> `0`; `tail == head` -> `0`; `used == cap` (including wraparound) -> `1`.
