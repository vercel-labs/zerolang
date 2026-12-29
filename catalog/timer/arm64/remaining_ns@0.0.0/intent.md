# timer-arm64/remaining_ns@0.0.0

Return saturating remaining nanoseconds until `deadline`: `deadline - now` when `deadline > now`, else `0` (zero underflow).

- ABI: `x0 = now` (`u64`), `x1 = deadline` (`u64`) -> `x0 = rem` (`u64`).
- Edge cases: `now < deadline`->`deadline - now`; `now == deadline`->`0`; `now > deadline`->`0`.
