# timer/remaining_ns@0.0.0

Return saturating remaining nanoseconds until `deadline`: `deadline - now` when `deadline > now`, else `0` (zero underflow).

- ABI: `rdi = now` (`u64`), `rsi = deadline` (`u64`) -> `rax = rem` (`u64`).
- Edge cases: `now < deadline`->`deadline - now`; `now == deadline`->`0`; `now > deadline`->`0`.
